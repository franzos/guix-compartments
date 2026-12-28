(define-module (compartments services)
  #:use-module (compartments guest)
  #:use-module (compartments levels)
  #:use-module (compartments packages)
  #:use-module (compartments vm)
  #:use-module (gnu packages admin)
  #:use-module ((gnu packages base) #:select (tar))
  #:use-module ((gnu packages gnupg) #:select (guile-gcrypt))
  #:use-module ((gnu packages freedesktop) #:select (waypipe))
  #:use-module (gnu packages glib)
  #:use-module (gnu packages linux)
  #:use-module (gnu packages networking)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services linux)
  #:use-module (gnu services shepherd)
  #:use-module (gnu system shadow)
  #:use-module (guix build-system trivial)
  #:use-module (guix gexp)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (guix packages)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:export (compartments-service-type
            %resume-hook))

(define %user "compartments")

(define %accounts
  (list (user-group (name %user) (system? #t))
        (user-group (name %display-group) (system? #t))
        (user-account
         (name %user)
         (group %user)
         (system? #t)
         (comment "Compartment VMM")
         (home-directory "/var/empty")
         (shell (file-append shadow "/sbin/nologin")))))

(define %activation
  #~(begin
      (use-modules (guix build utils))
      (mkdir-p "/var/log/compartments")))

(define (compartment-shepherd-service compartment compartments)
  (let ((name (compartment-name compartment)))
    (shepherd-service
     (provision (list (string->symbol name)))
     (requirement '(user-processes compartment-links))
     (documentation (string-append "Run the '" name "' compartment."))
     (auto-start? (compartment-auto-start? compartment))
     (start #~(make-forkexec-constructor
               (list #$(compartment-launcher compartment
                                             #:compartments compartments
                                             #:user %user))
               #:log-file #$(string-append "/var/log/compartments/" name
                                           ".log")))
     ;; The power button makes the guest shut down cleanly, which ends QEMU;
     ;; signal 0 only waits, and kills QEMU if the guest ignores it.
     (stop #~(lambda (process . arguments)
               ;; The socket is the VMM user's; a blocking connect to it
               ;; could hang shepherd.
               (let ((qmp (socket AF_UNIX (logior SOCK_STREAM SOCK_NONBLOCK)
                                  0)))
                 (catch 'system-error
                   (lambda ()
                     (connect qmp AF_UNIX
                              #$(string-append "/run/compartments/" name
                                               "/qmp.sock"))
                     (display #$%press-power-button qmp)
                     (force-output qmp))
                   (const #f))
                 (let ((status (apply (make-kill-destructor 0 #:grace-period 30)
                                      process arguments)))
                   (close-port qmp)
                   (false-if-exception
                    (delete-file #$(string-append "/run/compartments/" name
                                                  "/token")))
                   status)))))))

(define %press-power-button
  "{\"execute\":\"qmp_capabilities\"}
{\"execute\":\"system_powerdown\"}\n")

(define (usb-rules compartments)
  "Return udev rules that let the VMM open the USB devices COMPARTMENTS own."
  (match (delete-duplicates (append-map compartment-usb-devices compartments))
    (() '())
    (devices
     (list (udev-rule
            "90-compartments.rules"
            (string-concatenate
             (map (lambda (device)
                    (match (string-split device #\:)
                      ((vendor product)
                       (string-append
                        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"" vendor
                        "\", ATTR{idProduct}==\"" product
                        "\", GROUP=\"" %user "\", MODE=\"0660\"\n"))))
                  devices)))))))

;;;
;;; Lifecycle.
;;;
;;; Members of %display-group start and stop compartments through a socket
;;; that root's Shepherd listens on.  The socket gets a directory of its own:
;;; Shepherd makes the socket itself world-writable and leaves access to the
;;; directory, and /run/compartments has to stay open to the VMM user.
;;;

(define %control-socket "/run/compartments-control/control.sock")

(define %herd (file-append shepherd-1.0 "/bin/herd"))

(define %output-of
  #~(define (output-of program . arguments)
      "Return what PROGRAM prints, or #f if it fails."
      (match (pipe)
        ((input . output)
         (let* ((null-input  (open-input-file "/dev/null"))
                (null-output (open-output-file "/dev/null"))
                (pid (spawn program (cons program arguments)
                            #:environment '("LC_ALL=C")
                            #:input null-input
                            #:output output
                            #:error null-output)))
           (for-each close-port (list output null-input null-output))
           (let ((text (get-string-all input)))
             (close-port input)
             (and (eqv? 0 (status:exit-val (cdr (waitpid pid))))
                  text)))))))

(define (control-program compartments)
  "Return the program that answers one request on the control socket, for
COMPARTMENTS."
  (program-file
   "compartments-control"
   #~(begin
       (use-modules (ice-9 ftw)
                    (ice-9 match)
                    (ice-9 rdelim)
                    (ice-9 regex)
                    (ice-9 textual-ports)
                    (srfi srfi-1))

       #$%output-of

       (define (answer . words)
         (display (string-join words " "))
         (newline)
         (force-output))

       (define (read-request)
         (let loop ((chars '()) (count 0))
           (let ((char (read-char)))
             (cond ((eof-object? char) #f)
                   ((char=? char #\newline) (list->string (reverse chars)))
                   ((= count 64) #f)
                   (else (loop (cons char chars) (+ count 1)))))))

       (define (herd . arguments)
         (apply output-of #$%herd arguments))

       #$%usb-bus

       (define (replug name devices)
         ;; Take DEVICES, (VENDOR PRODUCT) lists, from NAME's QEMU and give
         ;; them back; return #f if that fails for one.
         (define qmp (socket AF_UNIX SOCK_STREAM 0))

         (define (execute command arguments)
           (format qmp "{\"execute\":\"~a\",\"arguments\":{~a},\"id\":0}~%"
                   command arguments)
           (force-output qmp)
           (let loop ()
             (match (read-line qmp)
               ((? eof-object?) (error "no reply from QEMU"))
               ;; Without the ID, it's the greeting or an event.
               ((? (lambda (line) (not (string-contains line "\"id\": 0"))))
                (loop))
               ((? (lambda (line) (string-contains line "\"error\": ")) line)
                (error "QEMU refused" line))
               (line line))))

         (define (replug-device id vendor product)
           (let* ((reply (false-if-exception
                          (execute "qom-get" (format #f "\"path\":\
\"/machine/peripheral/~a\",\"property\":\"parent_bus\"" id))))
                  (bus   (if reply
                             (match:substring
                              (string-match "(ehci|xhci)\\.0\"" reply) 1)
                             ;; It's missing: an earlier replug was cut off.
                             (usb-bus vendor product))))
             (when reply
               (execute "device_del" (format #f "\"id\":\"~a\"" id)))
             (execute "device_add"
                      (format #f "\"driver\":\"usb-host\",\"id\":\"~a\",\
\"bus\":\"~a.0\",\"vendorid\":~a,\"productid\":~a"
                              id bus
                              (string->number vendor 16)
                              (string->number product 16)))))

         ;; One that doesn't run has nothing to replug.
         (or (not (false-if-exception
                   (connect qmp AF_UNIX
                            (string-append "/run/compartments/" name
                                           "/qmp.sock"))))
             (begin
               (execute "qmp_capabilities" "")
               (not (memq #f
                          (map-in-order
                           (lambda (device index)
                             (false-if-exception
                              (apply replug-device
                                     (format #f "usb~a" index) device)))
                           devices (iota (length devices))))))))

       (define (replug-all)
         ;; Return the names of those that failed.
         (define children
           (map (match-lambda
                  ((name . devices)
                   (match (primitive-fork)
                     (0
                      (primitive-exit
                       (if (false-if-exception
                            ;; The socket is the VMM user's; root stays away.
                            (let ((account (getpwnam #$%user)))
                              (setgroups #())
                              (setgid (passwd:gid account))
                              (setuid (passwd:uid account))
                              (replug name devices)))
                           0
                           1)))
                     (pid (cons pid name)))))
                '#$(filter-map
                    (lambda (compartment)
                      (match (usb-device-ids compartment)
                        (() #f)
                        (devices
                         (cons (compartment-name compartment) devices))))
                    compartments)))

         ;; QEMU can stop a child, which runs as its user, so the children
         ;; get 10 seconds between them.
         (let loop ((pending children) (failed '()) (attempts 200))
           (match pending
             (() failed)
             (((pid . name) . rest)
              (match (waitpid pid WNOHANG)
                ((0 . _)
                 (if (zero? attempts)
                     (begin
                       (kill pid SIGKILL)
                       (waitpid pid)
                       (loop rest (cons name failed) 0))
                     (begin
                       (usleep 50000)
                       (loop pending failed (- attempts 1)))))
                ((_ . status)
                 (loop rest
                       (if (eqv? 0 (status:exit-val status))
                           failed
                           (cons name failed))
                       attempts)))))))

       ;; Every byte is a character, so no input fails to decode.
       (set-port-encoding! (current-input-port) "ISO-8859-1")
       (sigaction SIGALRM SIG_DFL)
       (alarm 5)
       (let ((request (read-request)))
         (alarm 0)
         (match (and request (string-split request #\space))
           (("resume")
            (match (replug-all)
              (()    (answer "ok"))
              (names (answer "error" "USB devices not replugged:"
                             (string-join names ", ")))))
           (((and verb (or "start" "stop" "status")) name)
            (cond ((not (member name '#$(map compartment-name compartments)))
                   (answer "error" "unknown compartment"))
                  ((string=? verb "status")
                   (match (herd "status" name)
                     (#f (answer "error" "status failed"))
                     (text (answer "ok" (if (string-contains text
                                                             "It is running")
                                            "running"
                                            "stopped")))))
                  ((herd verb name) (answer "ok"))
                  (else (answer "error" verb "failed"))))
           (_ (answer "error" "bad request")))))))

(define (control-shepherd-service compartments)
  (shepherd-service
   (provision '(compartments-control))
   (requirement '(user-processes))
   (documentation "Start and stop compartments for members of the display
group.")
   (start #~(make-inetd-constructor
             (list #$(control-program compartments))
             (list (endpoint (make-socket-address AF_UNIX #$%control-socket)
                             #:name "compartments-control"
                             #:socket-group #$%display-group
                             #:socket-directory-permissions #o750))
             #:service-name-stem "compartments-control"
             #:max-connections 8))
   (stop #~(make-inetd-destructor))))

(define %resume-hook
  ;; For elogind's system-sleep-hook-files.  QEMU doesn't recover a USB device
  ;; it holds across a suspend.
  (program-file
   "compartments-resume"
   #~(begin
       (use-modules (ice-9 match)
                    (ice-9 rdelim))

       (match (command-line)
         ((_ "post" . _)
          (let ((port (socket AF_UNIX SOCK_STREAM 0)))
            (connect port AF_UNIX #$%control-socket)
            (display "resume\n" port)
            (force-output port)
            (match (read-line port)
              ("ok" #t)
              (reply
               (format (current-error-port) "compartments: ~a~%" reply)
               (exit 1)))))
         (_ #t)))))

(define %read-token
  ;; For a program that has %handshake, defines 'fail' and uses (ice-9
  ;; textual-ports).
  #~(define (read-token name)
      ;; Only the display group can read it.
      (catch 'system-error
        (lambda ()
          (let ((token (call-with-input-file
                           (string-append
                            (or (getenv "COMPARTMENTS_RUNTIME_DIRECTORY")
                                "/run/compartments")
                            "/" name "/token")
                         get-string-all)))
            (unless (token? token)
              (fail "~a: its token is malformed" name))
            token))
        (lambda arguments
          (let ((errno (system-error-errno arguments)))
            (if (= errno ENOENT)
                (fail "~a: it is not running" name)
                (fail "~a: cannot read its token: ~a" name
                      (strerror errno))))))))

(define %windows-program
  ;; Run as "compartment-windows NAME CID" in a desktop session: show the
  ;; windows of compartment NAME, whose vsock address is CID, with a viewer
  ;; without a window for its sound, until the last of them is gone.
  (program-file
   "compartment-windows"
   (with-extensions (list guile-gcrypt)
     #~(begin
       (use-modules (gcrypt base16)
                    (gcrypt mac)
                    (ice-9 binary-ports)
                    (ice-9 format)
                    (ice-9 match)
                    (ice-9 textual-ports)
                    (rnrs bytevectors)
                    (srfi srfi-1)
                    (system foreign))

       #$%vsock
       #$%handshake

       (define (fail format-string . arguments)
         (format (current-error-port) "compartment: ~?~%"
                 format-string arguments)
         (exit 1))

       #$%read-token

       ;; Set by signal handlers.  Exiting from the handler itself could
       ;; happen inside false-if-exception, which would swallow it.
       (define terminated? #f)

       (define (check-signals)
         (when terminated?
           (exit 1)))

       (define (dial cid seconds)
         ;; A connection to the window session of CID that has started the
         ;; handshake, and the nonce it sent, as a pair; or #f once SECONDS
         ;; have passed.
         (let ((deadline (+ (now) seconds)))
           (let loop ()
             (check-signals)
             (match (vsock-connect cid #$%window-port)
               (#f
                (and (< (now) deadline)
                     (begin
                       (usleep 200000)
                       (loop))))
               (port
                (match (false-if-exception (host-hello port))
                  (#f
                   (close-port port)
                   #f)
                  (nonce (cons port nonce))))))))

       (define (taken? spare token seconds)
         ;; Whether the guest proves it knows TOKEN on SPARE and then takes
         ;; it for an app's connection within SECONDS.  The guest answers a
         ;; session's first connection at once, and takes it when the app
         ;; connects; later ones it answers only then.
         (match spare
           ((port . nonce)
            (and (eq? #t (false-if-exception
                          (host-check port token "window" nonce 5)))
                 (readable? port seconds)
                 (eqv? 99 (false-if-exception (get-u8 port)))))))

       ;; Bridges at once, and seconds without one before the session ends.
       (define %bridges 32)
       (define %grace 3)

       (define children '())

       (define (reaped!)
         ;; The children that have exited since the last call.
         (let loop ((pids '()))
           (match (false-if-exception (waitpid WAIT_ANY WNOHANG))
             ((or #f (0 . _))
              (set! children (remove (lambda (pid) (memv pid pids))
                                     children))
              pids)
             ((pid . _) (loop (cons pid pids))))))

       (define (stop)
         (for-each (lambda (pid)
                     (false-if-exception (kill pid SIGTERM)))
                   children)
         (for-each (lambda (pid)
                     (false-if-exception (waitpid pid)))
                   children)
         (set! children '()))

       (define (spawn-child program arguments . options)
         (let ((pid (apply spawn program arguments options)))
           (set! children (cons pid children))
           pid))

       (define (run-session name cid token client-socket)
         (let ((client (spawn-child
                        #$(file-append waypipe "/bin/waypipe")
                        (list "waypipe" "--no-gpu"
                              "--secctx" (string-append "compartment." name)
                              "--socket" client-socket "client")))
               (viewer (spawn-child
                        #$(file-append compartment-view
                                       "/bin/compartment-view")
                        (list "compartment-view" "--no-window" name)))
               (start  (now)))
           (define (ended? gone)
             (or (memv client gone) (memv viewer gone)))

           (let loop ()
             (check-signals)
             (unless (file-exists? client-socket)
               (when (or (ended? (reaped!)) (> (now) (+ start 5)))
                 (fail "~a: waypipe did not start" name))
               (usleep 100000)
               (loop)))
           ;; One connection waits on the guest for the next window; the
           ;; guest writes "c" on it when it takes it.
           (let loop ((spare     (or (dial cid 60)
                                     (fail "~a: its window session does not \
answer" name)))
                      (bridges   '())
                      (last-busy #f))
             (check-signals)
             (let* ((gone      (reaped!))
                    (bridges   (remove (lambda (pid) (memv pid gone))
                                       bridges))
                    (last-busy (if (pair? bridges) (now) last-busy)))
               (cond ((ended? gone) #t)
                     ((and (null? bridges)
                           (> (now) (if last-busy
                                        (+ last-busy %grace)
                                        (+ start 60))))
                      #t)
                     ((and (not spare) (= (length bridges) %bridges))
                      (usleep 1000000)
                      (loop #f bridges last-busy))
                     (else
                      (let ((spare (or spare (dial cid 5))))
                        (cond ((not spare) #t)
                              ((readable? (car spare) 1)
                               (if (taken? spare token (if last-busy 5 60))
                                   (let ((pid (spawn-child
                                               #$(file-append socat
                                                              "/bin/socat")
                                               (list "socat" "FD:0"
                                                     (string-append
                                                      "UNIX-CONNECT:"
                                                      client-socket))
                                               #:input (car spare))))
                                     (close-port (car spare))
                                     (loop #f (cons pid bridges) (now)))
                                   ;; The guest ended the session, or isn't
                                   ;; the compartment's.
                                   #t))
                              (else (loop spare bridges last-busy))))))))))

       (match (command-line)
         ((_ name (= string->number (? integer? cid)))
          (unless (and (getenv "XDG_RUNTIME_DIR") (getenv "WAYLAND_DISPLAY"))
            (fail "~a: its windows need a Wayland session" name))
          (let* ((token  (read-token name))
                 (base   (string-append (getenv "XDG_RUNTIME_DIR")
                                        "/compartment-" name))
                 (lock   (open-file (string-append base ".lock") "a"))
                 (client-socket (string-append base ".sock")))
            (catch 'system-error
              (lambda ()
                (flock lock (logior LOCK_EX LOCK_NB)))
              (lambda _
                (fail "~a: its windows are open already" name)))
            (when (file-exists? client-socket)
              (delete-file client-socket))
            (sigaction SIGPIPE SIG_IGN)
            (for-each (lambda (signal)
                        (sigaction signal
                          (lambda _
                            (set! terminated? #t))))
                      (list SIGINT SIGTERM SIGHUP))
            (dynamic-wind
              (const #t)
              (lambda ()
                (run-session name cid token client-socket))
              stop)))
         (_
          (fail "usage: compartment-windows NAME CID")))))))

(define (compartment-program screens windows transfers clipboards)
  "Return the 'compartment' command; SCREENS are the names of the compartments
that have a screen, WINDOWS the (NAME . CID) pairs of those that show their
windows, TRANSFERS the (NAME . CID) pairs of those whose transfers are not
'none, with a CID of #f for those that have none, and CLIPBOARDS the (NAME .
TRANSFERS) pairs of those whose viewer shares the clipboard."
  (program-file
   "compartment"
   (with-extensions (list guile-gcrypt)
     #~(begin
       (use-modules (gcrypt base16)
                    (gcrypt mac)
                    (ice-9 binary-ports)
                    (ice-9 format)
                    (ice-9 ftw)
                    (ice-9 match)
                    (ice-9 rdelim)
                    (ice-9 textual-ports)
                    (rnrs bytevectors)
                    (srfi srfi-1)
                    (srfi srfi-11)
                    (system foreign))

       #$%output-of
       #$%vsock
       #$%handshake
       #$%transfers

       (define (note format-string . arguments)
         (format (current-error-port) "compartment: ~?~%"
                 format-string arguments))

       (define (fail . arguments)
         (apply note arguments)
         (exit 1))

       #$%read-token

       (define (transfers-cid name)
         ;; NAME's vsock-cid, if NAME may transfer.
         (match (assoc name '#$transfers)
           (#f
            (fail "~a: no compartment with transfers by that name" name))
           ((_ . #f)
            (fail "~a: its transfers need a vsock-cid" name))
           ((_ . cid) cid)))

       (define (transfers-connection name request)
         ;; A connection to NAME's transfers agent, which has proven that it
         ;; knows NAME's token, and which REQUEST has been sent to.
         (let* ((cid   (transfers-cid name))
                (token (read-token name))
                (port  (or (vsock-connect cid #$%transfers-port)
                           (fail "~a: its transfers agent does not answer; \
is transfers-service-type in its system?" name)))
                (mine  (host-hello port)))
           (match (false-if-exception (host-check port token "transfers" mine 5))
             (#t #t)
             ('wrong
              (fail "~a: what answers at its vsock-cid doesn't know its token"
                    name))
             (_ (fail "~a: its transfers agent gives no answer" name)))
           (put-string port (string-append request "\n"))
           port))

       (define (read-answer port seconds)
         ;; The first line PORT sends within SECONDS, at most 256 bytes of it,
         ;; or #f.
         (let ((deadline (+ (now) seconds)))
           (let loop ((chars '()) (count 0))
             (define (line)
               (and (pair? chars) (list->string (reverse chars))))

             (cond ((= count 256) (line))
                   ((not (readable? port (- deadline (now)))) #f)
                   (else
                    (match (read-char port)
                      ((? eof-object?) (line))
                      (#\newline (list->string (reverse chars)))
                      (char (loop (cons char chars) (+ count 1)))))))))

       (define (refused name answer)
         (fail "~a: ~a" name
               (if (and answer (string-prefix? "error " answer))
                   (printable (string-drop answer 6))
                   "no answer")))

       (define (copy-in name files)
         (transfers-cid name)
         (let ((files (filter-map
                       (lambda (file)
                         (match (false-if-exception (stat:type (lstat file)))
                           (#f (fail "~a: no such file" (printable file)))
                           ((or 'regular 'directory)
                            (let ((file (canonicalize-path file)))
                              (cons (dirname file) (basename file))))
                           (_
                            (note "left out ~a: not a directory or a regular \
file" (printable file))
                            #f)))
                       files)))
           (let ((names (map cdr files)))
             (unless (equal? names (delete-duplicates names))
               (fail "two of the files have the same name")))
           (when (null? files)
             (fail "nothing to copy"))
           (let ((port (transfers-connection name "in")))
             (sigaction SIGPIPE SIG_IGN)
             (let-values (((problem left-out) (send-files port files)))
               (for-each (lambda (file)
                           (note "left out ~a: not a directory or a regular \
file" (printable file)))
                         left-out)
               (false-if-exception (shutdown port 1))
               (match (read-answer port 300)
                 ("ok" #t)
                 ((? (lambda (answer)
                       (and (string? answer)
                            (string-prefix? "ok skipped: " answer)))
                     answer)
                  (note "~a: left out, its inbox has them already: ~a" name
                        (printable (string-drop answer 12))))
                 (answer
                  (if (and problem (not answer))
                      (fail "~a: ~a" name problem)
                      (refused name answer))))))))

       (define (copy-out name target)
         (transfers-cid name)
         (let ((type (false-if-exception (stat:type (lstat target)))))
           (when (and type (not (eq? type 'directory)))
             (fail "~a is not a directory" (printable target))))
         (let* ((port  (transfers-connection name "out"))
                (spool (receive-spool port (or (getenv "TMPDIR") "/tmp"))))
           (close-port port)
           (when (string? spool)
             (fail "~a: refused what it sent: ~a" name spool))
           (let ((problem (listing-problem spool)))
             (when problem
               (fail "~a: refused what it sent: ~a" name problem)))
           (let-values (((problem skipped) (unpack spool target)))
             (close-port spool)
             (when problem
               (fail "~a: refused what it sent: ~a" name problem))
             (display target)
             (newline)
             (force-output)
             (unless (null? skipped)
               (note "~a: left out, ~a has them already: ~a" name
                     (printable target)
                     (string-join (map printable skipped) ", "))))))

       (define (clipboard-name name)
         (unless (assoc name '#$clipboards)
           (fail "~a: no compartment with a clipboard by that name" name)))

       (define (clipboard-in name)
         ;; Put the text on standard input on NAME's clipboard.
         (clipboard-name name)
         (let ((text (or (read-limited (current-input-port) %clipboard-limit
                                       10)
                         (fail "the text is over 1 MiB"))))
           (let ((port (transfers-connection name "clip-in")))
             (sigaction SIGPIPE SIG_IGN)
             (catch 'transfer-stalled
               (lambda ()
                 (alarm 10)
                 (put-bytevector port text)
                 (alarm 0))
               (lambda _
                 (fail "~a: it doesn't take the text" name)))
             (false-if-exception (shutdown port 1))
             (match (read-answer port 10)
               ("ok" #t)
               (answer (refused name answer))))))

       (define (clipboard-out name)
         ;; Print the text on NAME's clipboard.
         (clipboard-name name)
         (let ((port     (transfers-connection name "clip-out"))
               (deadline (+ (now) 10)))
           (false-if-exception (shutdown port 1))
           (match (read-answer port 10)
             ("ok"
              (put-bytevector (current-output-port)
                              (or (read-limited port %clipboard-limit
                                                (- deadline (now)))
                                  (fail "~a: its text is over 1 MiB or late"
                                        name)))
              (force-output (current-output-port)))
             (answer (refused name answer)))))

       (define (request verb name)
         (let ((port (socket AF_UNIX SOCK_STREAM 0)))
           (catch 'system-error
             (lambda ()
               (connect port AF_UNIX #$%control-socket))
             (lambda arguments
               (let ((errno (system-error-errno arguments)))
                 (cond ((= errno ENOENT)
                        (fail "~a is missing; is compartments-control running?"
                              #$%control-socket))
                       ((= errno EACCES)
                        (fail "permission denied; you need to be in the ~a \
group" #$%display-group))
                       (else
                        (fail "~a: ~a" #$%control-socket (strerror errno)))))))
           (format port "~a ~a~%" verb name)
           (force-output port)
           (let ((line (read-line port)))
             (close-port port)
             (match (if (eof-object? line) '() (string-split line #\space))
               (("ok" . words) words)
               (("error" . words) (fail "~a: ~a" name (string-join words " ")))
               (_ (fail "~a: no answer" name))))))

       (define (await-screen name)
         (let loop ((attempts 300))
           (unless (let ((reply (output-of
                                 #$(file-append dbus "/bin/dbus-send")
                                 (string-append "--bus=unix:path=\
/run/compartments/" name "/display-bus.sock")
                                 "--print-reply" "--dest=org.freedesktop.DBus"
                                 "/org/freedesktop/DBus"
                                 "org.freedesktop.DBus.NameHasOwner"
                                 "string:org.qemu")))
                     (and reply (string-contains reply "boolean true")))
             (when (zero? attempts)
               (fail "~a: its screen did not appear" name))
             (usleep 100000)
             (loop (- attempts 1)))))

       (match (command-line)
         ((_ "open" name)
          (unless (member name '#$screens)
            (fail "~a: no compartment with a screen by that name" name))
          (request "start" name)
          (await-screen name)
          (match (assoc name '#$windows)
            ((_ . cid)
             (execl #$(and (pair? windows) %windows-program)
                    "compartment-windows" name
                    (number->string cid)))
            (#f
             (apply execl #$(and (pair? screens)
                                 (file-append compartment-view
                                              "/bin/compartment-view"))
                    "compartment-view"
                    (append
                     (match (assoc name '#$clipboards)
                       ((_ . transfers)
                        ;; The clipboard goes through this command.
                        (list (string-append "--transfers=" transfers)
                              (string-append "--helper="
                                             (canonicalize-path
                                              (car (command-line))))))
                       (#f '()))
                     (list name))))))
         ((_ (and verb (or "start" "stop")) name)
          (request verb name))
         ((_ "status" name)
          (display (string-join (request "status" name) " "))
          (newline))
         ((_ "copy-in" name file files ...)
          (copy-in name (cons file files)))
         ((_ "copy-out" name)
          (transfers-cid name)
          (let ((downloads (string-append (or (getenv "HOME")
                                              (passwd:dir (getpwuid (getuid))))
                                          "/Downloads")))
            (match (false-if-exception (stat:type (lstat downloads)))
              (#f (mkdir downloads))
              ('directory #t)
              (_ (fail "~a is not a directory" (printable downloads))))
            (copy-out name (string-append downloads "/" name))))
         ((_ "copy-out" name directory)
          (copy-out name directory))
         ((_ "clipboard-in" name)
          (clipboard-in name))
         ((_ "clipboard-out" name)
          (clipboard-out name))
         (_
          (fail "usage: compartment open|start|stop|status NAME, \
compartment copy-in NAME FILE..., compartment copy-out NAME [DIRECTORY]")))))))

(define (lifecycle-package compartments)
  "Return a package with the 'compartment' command and a desktop entry for
each of COMPARTMENTS that has a screen."
  (let ((screens (filter-map (lambda (compartment)
                               (and (compartment-graphics compartment)
                                    (compartment-name compartment)))
                             compartments))
        (windows (filter-map (lambda (compartment)
                               (and (eq? (compartment-display compartment)
                                         'windows)
                                    (cons (compartment-name compartment)
                                          (compartment-vsock-cid
                                           compartment))))
                             compartments))
        (transfers (filter-map (lambda (compartment)
                                 (and (not (eq? (compartment-transfers
                                                 compartment)
                                                'none))
                                      (cons (compartment-name compartment)
                                            (compartment-vsock-cid
                                             compartment))))
                               compartments))
        (clipboards (filter-map (lambda (compartment)
                                  (and (not (eq? (compartment-transfers
                                                  compartment)
                                                 'none))
                                       (eq? (compartment-display compartment)
                                            'desktop)
                                       (compartment-vsock-cid compartment)
                                       (cons (compartment-name compartment)
                                             (symbol->string
                                              (compartment-transfers
                                               compartment)))))
                                compartments)))
    (package
      (name "compartment")
      (version "0")
      (source #f)
      (build-system trivial-build-system)
      (arguments
       (list
        #:modules '((guix build utils))
        #:builder
        #~(begin
            (use-modules (guix build utils))
            (let ((bin          (string-append #$output "/bin"))
                  (applications (string-append #$output "/share/applications")))
              (mkdir-p bin)
              (symlink #$(compartment-program screens windows transfers
                                              clipboards)
                       (string-append bin "/compartment"))
              (mkdir-p applications)
              (for-each (lambda (name)
                          (call-with-output-file
                              (string-append applications "/compartment-"
                                             name ".desktop")
                            (lambda (port)
                              (format port "[Desktop Entry]
Type=Application
Name=~a
Exec=~a/compartment open ~a
Icon=computer
" name bin name))))
                        '#$screens)))))
      ;; What the command runs; Guix grafts only what it finds here.
      (inputs (append (list dbus guile-gcrypt tar)
                      (if (pair? screens) (list compartment-view) '())
                      (if (pair? windows) (list socat waypipe) '())))
      (home-page "https://git.gofranz.com/franz/guix-compartments")
      (synopsis "Start, stop and open the host's compartments")
      (description
       "The @command{compartment} command starts, stops and opens the
compartments the host service runs and copies files in and out of them, and a
desktop entry opens each one that has a screen.")
      (license license:gpl3+))))

(define (idle-stop-program compartments)
  "Return a program that stops each of COMPARTMENTS whose display bus has had
no viewer for its idle-stop minutes."
  (program-file
   "compartments-idle-stop"
   #~(begin
       (use-modules (ice-9 match)
                    (ice-9 regex)
                    (ice-9 textual-ports)
                    (srfi srfi-1))

       #$%output-of

       (define (viewer-count bus)
         ;; Connections to BUS other than QEMU's and this query's, or #f when
         ;; BUS cannot be reached.
         (define (call method . arguments)
           (apply output-of #$(file-append dbus "/bin/dbus-send")
                  (string-append "--bus=unix:path=" bus)
                  "--print-reply" "--reply-timeout=2000"
                  "--dest=org.freedesktop.DBus"
                  "/org/freedesktop/DBus"
                  (string-append "org.freedesktop.DBus." method)
                  arguments))

         (define (field pattern text)
           (let ((found (string-match pattern text)))
             (and found (match:substring found 1))))

         ;; The VMM user owns BUS and what answers on it: no symlinks, and
         ;; a reply that doesn't parse counts as a viewer.
         (let ((reply (and (file-exists? bus)
                           (eq? 'socket (stat:type (lstat bus)))
                           (call "ListNames"))))
           (and reply
                ;; QEMU and its bus run as the user that owns the socket.
                (let ((vmm (stat:uid (stat bus)))
                      (own (field "destination=([^ ]+)" reply)))
                  (count (lambda (name)
                           (and (string-prefix? ":" name)
                                (not (equal? name own))
                                (let* ((reply (call "GetConnectionUnixUser"
                                                    (string-append "string:"
                                                                   name)))
                                       (uid   (and reply
                                                   (field "uint32 ([0-9]+)"
                                                          reply))))
                                  (not (and uid
                                            (eqv? vmm
                                                  (string->number uid)))))))
                         (let ((names (map (lambda (found)
                                             (match:substring found 1))
                                           (list-matches
                                            "string \"([^\"]*)\"" reply))))
                           (take names (min 16 (length names)))))))))

       (define directory "/run/compartments-idle")

       (unless (file-exists? directory)
         (mkdir directory #o700))

       (for-each
        (match-lambda
          ((name minutes)
           (let ((bus   (string-append "/run/compartments/" name
                                       "/display-bus.sock"))
                 (stamp (string-append directory "/" name)))
             (if (eqv? 0 (false-if-exception (viewer-count bus)))
                 ;; The stamp marks when the compartment was first seen idle
                 ;; in this run of it.
                 (if (and (file-exists? stamp)
                          (>= (stat:mtime (stat stamp))
                              (stat:mtime (stat bus))))
                     (when (>= (- (current-time) (stat:mtime (stat stamp)))
                               (* 60 minutes))
                       (delete-file stamp)
                       (output-of #$%herd "stop" name))
                     (begin
                       (call-with-output-file stamp (const #t))
                       (utime stamp)))
                 (when (file-exists? stamp)
                   (delete-file stamp))))))
        '#$(filter-map (lambda (compartment)
                         (and (compartment-idle-stop compartment)
                              (list (compartment-name compartment)
                                    (compartment-idle-stop compartment))))
                       compartments)))))

(define (idle-stop-shepherd-services compartments)
  (if (any compartment-idle-stop compartments)
      (list (shepherd-service
             (provision '(compartments-idle-stop))
             (requirement '(user-processes))
             (modules '((shepherd service timer)))
             (documentation "Stop compartments that have had no viewer for
their idle-stop minutes.")
             (start #~(make-timer-constructor
                       (calendar-event #:seconds '(0))
                       (command (list #$(idle-stop-program compartments)))
                       #:wait-for-termination? #t))
             (stop #~(make-timer-destructor))))
      '()))

(define (profile-packages compartments)
  "Return the 'compartment' command and desktop entries, and the viewer when
one of COMPARTMENTS has a screen to show."
  (cons (lifecycle-package compartments)
        (if (any compartment-graphics compartments)
            (list compartment-view)
            '())))

(define (links-shepherd-service compartments)
  (shepherd-service
   (provision '(compartment-links))
   (requirement '(user-processes))
   (one-shot? #t)
   (documentation "Create the network namespace that links compartments.")
   (start #~(lambda _
              (let ((ip #$(file-append iproute "/sbin/ip")))
                (unless (file-exists? #$%links-namespace)
                  (system* ip "netns" "add" "compartments"))
                (zero? (system* ip "netns" "exec" "compartments"
                                #$(compartment-links-program compartments))))))))

(define (compartment-shepherd-services config)
  (let ((compartments (resolve-configuration config)))
    (cons* (links-shepherd-service compartments)
           (control-shepherd-service compartments)
           (append (idle-stop-shepherd-services compartments)
                   (map (lambda (compartment)
                          (compartment-shepherd-service compartment
                                                        compartments))
                        compartments)))))

(define compartments-service-type
  (service-type
   (name 'compartments)
   (extensions
    (list (service-extension shepherd-root-service-type
                             compartment-shepherd-services)
          (service-extension udev-service-type
                             (compose usb-rules resolve-configuration))
          (service-extension kernel-module-loader-service-type
                             (const '("vhost_vsock")))
          (service-extension account-service-type (const %accounts))
          (service-extension profile-service-type
                             (compose profile-packages resolve-configuration))
          (service-extension activation-service-type (const %activation))))
   (compose concatenate)
   (extend extend-configuration)
   (default-value (compartments-configuration))
   (description
    "Run the compartments of a @code{compartments-configuration} as Shepherd
services named after them.  Each guest system is part of the host's closure, so
rolling the host back rolls its guests back too.")))
