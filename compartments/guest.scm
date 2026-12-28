(define-module (compartments guest)
  #:use-module (gnu bootloader)
  #:use-module (gnu bootloader grub)
  #:use-module ((gnu packages base) #:select (tar))
  #:use-module ((gnu packages gnupg) #:select (guile-gcrypt))
  #:use-module (gnu packages networking)
  #:use-module ((gnu packages freedesktop) #:select (waypipe))
  #:use-module ((gnu packages xdisorg) #:select (wl-clipboard))
  #:use-module (gnu services)
  #:use-module ((gnu services linux) #:select (kernel-module-loader-service-type))
  #:use-module (gnu services shepherd)
  #:use-module (gnu system)
  #:use-module (gnu system file-systems)
  #:use-module (guix gexp)
  #:use-module (guix records)
  #:export (%base-guest
            vsock-ssh-service-type

            %window-port
            %token-name
            %vsock
            %handshake
            %host-connections
            window-session-configuration
            window-session-configuration?
            window-session-configuration-user
            window-session-configuration-command
            window-session-service-type

            %transfers-port
            %transfers
            transfers-configuration
            transfers-configuration?
            transfers-configuration-user
            transfers-configuration-clipboard?
            transfers-service-type))

(define %base-guest
  ;; The fields a guest never needs to care about, to inherit from.
  (operating-system
    (host-name "guest")
    (timezone "Etc/UTC")
    (bootloader (bootloader-configuration
                  (bootloader grub-bootloader)
                  (targets '())))
    (firmware '())
    (file-systems %base-file-systems)))

(define (vsock-ssh-shepherd-service port)
  (list (shepherd-service
         (provision '(vsock-ssh))
         (requirement '(ssh-daemon))
         (documentation "Forward a vsock port to the local SSH daemon.")
         (start #~(make-forkexec-constructor
                   (list #$(file-append socat "/bin/socat")
                         #$(string-append "VSOCK-LISTEN:" (number->string port)
                                          ",reuseaddr,fork")
                         "TCP:127.0.0.1:22")))
         (stop #~(make-kill-destructor)))))

(define vsock-ssh-service-type
  (service-type
   (name 'vsock-ssh)
   (extensions
    (list (service-extension shepherd-root-service-type
                             vsock-ssh-shepherd-service)))
   (default-value 22)
   (description
    "Make the guest's SSH daemon reachable from the host over vsock, on the
given port.  It needs no network interface in the guest.")))


;;;
;;; Window session.
;;;
;;; The guest's apps show as windows on the host through waypipe.  The host
;;; dials the guest's vsock port and keeps one such connection waiting; for
;;; each Wayland connection the guest's waypipe makes, the guest takes the
;;; waiting one, proves to the host that it knows the compartment's token and
;;; checks the host's proof (see %handshake), writes "c" on it and joins the
;;; two.  Nothing listens on the host.  The first connection starts a
;;; session; when its command exits, the guest closes the next waiting
;;; connection without writing.
;;;
;;; The launcher creates the token for each boot and hands it to the guest
;;; through QEMU's firmware configuration.
;;;

(define %window-port
  ;; The vsock port a guest's window session listens on.
  4001)

(define %token-name
  ;; The name of the compartment's token in QEMU's firmware configuration.
  "opt/compartments/token")

(define %vsock
  ;; Definitions for vsock sockets, which Guile cannot address itself, for a
  ;; program that uses (rnrs bytevectors) and (system foreign).
  #~(begin
      (define AF_VSOCK 40)

      (define (vsock-procedure name . arguments)
        (pointer->procedure int (dynamic-func name (dynamic-link)) arguments))

      (define (vsock-address cid port)
        ;; struct sockaddr_vm.
        (let ((address (make-bytevector 16 0)))
          (bytevector-u16-native-set! address 0 AF_VSOCK)
          (bytevector-u32-native-set! address 4 port)
          (bytevector-u32-native-set! address 8 cid)
          address))

      (define (vsock-connect cid port)
        "Return a port connected to PORT of CID, or #f."
        (let ((connection (socket AF_VSOCK SOCK_STREAM 0)))
          (if (zero? ((vsock-procedure "connect" int '* int)
                      (port->fdes connection)
                      (bytevector->pointer (vsock-address cid port)) 16))
              (begin
                (setvbuf connection 'none)
                (set-port-encoding! connection "ISO-8859-1")
                connection)
              (begin
                (close-port connection)
                #f))))

      (define (vsock-listen port)
        (let ((listener (socket AF_VSOCK SOCK_STREAM 0)))
          (unless (zero? ((vsock-procedure "bind" int '* int)
                          (port->fdes listener)
                          (bytevector->pointer
                           (vsock-address #xffffffff port)) ;VMADDR_CID_ANY
                          16))
            (error "cannot bind vsock port" port))
          (listen listener 8)
          listener))

      (define (vsock-accept listener)
        "Return the next connection on LISTENER and its peer's CID as a pair."
        (let* ((address (make-bytevector 16 0))
               (size    (make-bytevector 4 0))
               (fd      (begin
                          (bytevector-u32-native-set! size 0 16)
                          ((vsock-procedure "accept" int '* '*)
                           (port->fdes listener)
                           (bytevector->pointer address)
                           (bytevector->pointer size)))))
          (when (negative? fd)
            (error "cannot accept a vsock connection"))
          (let ((port (fdopen fd "r+")))
            (setvbuf port 'none)
            (cons port (bytevector-u32-native-ref address 8)))))))

(define %handshake
  ;; Definitions for proving the compartment's token over a connection without
  ;; sending it, for a program run with guile-gcrypt that uses (gcrypt
  ;; base16), (gcrypt mac), (ice-9 binary-ports), (ice-9 textual-ports),
  ;; (rnrs bytevectors) and (srfi srfi-1).  The host sends a nonce; the guest
  ;; answers with its own and a MAC of both; only if that checks out does the
  ;; host answer with a MAC of its own.  So a VM that takes over a stopped
  ;; compartment's vsock-cid learns nothing from the host.
  #~(begin
      (define (now)
        (/ (get-internal-real-time) internal-time-units-per-second))

      (define* (readable? port #:optional seconds)
        (pair? (car (apply select (list port) '() '()
                           (if seconds (list (max 0 seconds)) '())))))

      (define (token? text)
        (and (string? text)
             (= 64 (string-length text))
             (string-every (string->char-set "0123456789abcdef") text)))

      (define (nonce)
        (bytevector->base16-string
         (call-with-input-file "/dev/urandom"
           (lambda (port)
             (get-bytevector-n port 32))
           #:binary #t)))

      (define (proof token purpose role first second)
        ;; PURPOSE keeps a proof for one port from serving on another.
        (bytevector->base16-string
         (sign-data (base16-string->bytevector token)
                    (string->utf8 (string-append purpose ":" role ":" first
                                                 second))
                    #:algorithm (mac-algorithm hmac-sha256))))

      (define (same? expected actual)
        (and (= (string-length expected) (string-length actual))
             (zero? (fold (lambda (expected actual difference)
                            (logior difference
                                    (logxor (char->integer expected)
                                            (char->integer actual))))
                          0
                          (string->list expected)
                          (string->list actual)))))

      (define (read-text port count seconds)
        ;; COUNT characters from PORT, or #f unless they come within SECONDS.
        (let ((deadline (+ (now) seconds)))
          (let loop ((chars '()) (received 0))
            (if (= received count)
                (list->string (reverse chars))
                (and (readable? port (- deadline (now)))
                     (let ((char (read-char port)))
                       (and (char? char)
                            (loop (cons char chars) (+ received 1)))))))))

      (define (host-hello port)
        "Start the handshake on PORT; return the nonce it sent."
        (let ((mine (nonce)))
          (put-string port mine)
          mine))

      (define (host-check port token purpose mine seconds)
        "Check that the guest on PORT, where 'host-hello' sent MINE, proves
within SECONDS that it knows TOKEN for PURPOSE, and if it does, prove it to
the guest too.  Return #t, 'wrong for a wrong proof, or #f for no answer."
        (let ((answer (read-text port 128 seconds)))
          (cond ((not answer) #f)
                ((same? (proof token purpose "guest" mine
                               (substring answer 0 64))
                        (substring answer 64))
                 (put-string port (proof token purpose "host"
                                         (substring answer 0 64) mine))
                 #t)
                (else 'wrong))))

      (define (guest-check port token purpose seconds)
        "Whether the host on PORT proves within SECONDS that it knows TOKEN for
PURPOSE.  Its nonce is sent first thing, so it gets half a second."
        (let ((theirs (read-text port 64 1/2)))
          (and theirs
               (let ((mine (nonce)))
                 (put-string port
                             (string-append mine
                                            (proof token purpose "guest"
                                                   theirs mine)))
                 (let ((answer (read-text port 64 seconds)))
                   (and answer
                        (same? (proof token purpose "host" mine theirs)
                               answer)))))))))

(define %host-connections
  ;; Definitions for a program that answers the host only; it also has
  ;; %vsock and %handshake and uses (ice-9 match).
  #~(define (next-host listener authentic? seconds)
      ;; The next connection on LISTENER from the host that AUTHENTIC?
      ;; accepts, or #f after SECONDS; without SECONDS, wait for one.
      (let ((deadline (and seconds (+ (now) seconds))))
        (let loop ()
          (and (readable? listener (and deadline (- deadline (now))))
               (match (false-if-exception (vsock-accept listener))
                 ((port . 2)
                  (set-port-encoding! port "ISO-8859-1")
                  (if (false-if-exception (authentic? port))
                      port
                      (begin
                        (close-port port)
                        (loop))))
                 ((port . _)
                  (close-port port)
                  (loop))
                 (#f (loop))))))))

(define (agent-shepherd-service provision documentation program user log-file
                                runtime-directory?)
  "Return a service that runs PROGRAM as USER with the compartment's token in
COMPARTMENT_TOKEN, and with a runtime directory if RUNTIME-DIRECTORY? is true.
It does not start without a well-formed token."
  (shepherd-service
   (provision provision)
   (requirement '(user-processes user-homes kernel-module-loader))
   (modules (cons '(ice-9 textual-ports) %default-modules))
   (documentation documentation)
   (start #~(lambda _
              (let* ((account (getpwnam #$user))
                     (runtime (string-append
                               "/run/user/"
                               (number->string (passwd:uid account))))
                     (token   (call-with-input-file
                                  #$(string-append
                                     "/sys/firmware/qemu_fw_cfg/by_name/"
                                     %token-name "/raw")
                                get-string-all)))
                (unless (and (= 64 (string-length token))
                             (string-every
                              (string->char-set "0123456789abcdef") token))
                  (error "the compartment's token is malformed"))
                (when #$runtime-directory?
                  (unless (file-exists? "/run/user")
                    (mkdir "/run/user" #o755))
                  (unless (file-exists? runtime)
                    (mkdir runtime #o700)
                    (chown runtime (passwd:uid account)
                           (passwd:gid account))))
                ((make-forkexec-constructor
                  (list #$program)
                  #:user #$user
                  #:group (group:name (getgrgid (passwd:gid account)))
                  #:supplementary-groups #$(user-groups user)
                  #:log-file #$log-file
                  #:environment-variables
                  (append
                   (list (string-append "HOME=" (passwd:dir account))
                         (string-append "USER=" #$user)
                         (string-append "COMPARTMENT_TOKEN=" token)
                         "PATH=/run/current-system/profile/bin"
                         "XDG_DATA_DIRS=/run/current-system/profile/share")
                   (if #$runtime-directory?
                       (list (string-append "XDG_RUNTIME_DIR=" runtime))
                       '())))))))
   (stop #~(make-kill-destructor))))

(define-record-type* <window-session-configuration>
  window-session-configuration make-window-session-configuration
  window-session-configuration?
  (user    window-session-configuration-user)     ;string
  ;; The program and its arguments, strings or file-like objects; its
  ;; windows show on the host.
  (command window-session-configuration-command))

(define (window-session-program config)
  (program-file
   "window-session"
   (with-extensions (list guile-gcrypt)
     #~(begin
       (use-modules (gcrypt base16)
                    (gcrypt mac)
                    (ice-9 binary-ports)
                    (ice-9 match)
                    (ice-9 textual-ports)
                    (rnrs bytevectors)
                    (srfi srfi-1)
                    (system foreign))

       #$%vsock
       #$%handshake
       #$%host-connections

       (define token
         (let ((token (getenv "COMPARTMENT_TOKEN")))
           (unsetenv "COMPARTMENT_TOKEN")
           token))

       (define socket-file
         (string-append (getenv "XDG_RUNTIME_DIR") "/waypipe.sock"))

       (define listener (vsock-listen #$%window-port))

       (define (reaped)
         (let loop ((pids '()))
           (match (false-if-exception (waitpid WAIT_ANY WNOHANG))
             ((or #f (0 . _)) pids)
             ((pid . _) (loop (cons pid pids))))))

       (define (authentic? port)
         ;; Nothing may follow the handshake; a waiting connection the host
         ;; has closed reads as EOF.
         (and (guest-check port token "window" 2)
              (not (readable? port 0))))

       (define (next-session-host seconds)
         (next-host listener authentic? seconds))

       (define (take! host)
         ;; Tell HOST its connection is taken; #f if it went away.
         (false-if-exception
          (begin
            (display "c" host)
            #t)))

       (define (run-session first)
         (when (file-exists? socket-file)
           (delete-file socket-file))
         (let ((unix (socket PF_UNIX SOCK_STREAM 0)))
           (bind unix AF_UNIX socket-file)
           (listen unix 8)
           (let ((server (spawn #$(file-append waypipe "/bin/waypipe")
                                (list "waypipe" "--no-gpu"
                                      "--socket" socket-file
                                      "--display" "wayland-window"
                                      "server" "--"
                                      #$@(window-session-configuration-command
                                          config)))))
             (let loop ((waiting first))
               (cond ((readable? unix 1)
                      (let ((app (car (accept unix))))
                        (let take ((host (or waiting (next-session-host 10))))
                          (cond ((not host)
                                 (close-port app)
                                 (loop #f))
                                ((take! host)
                                 (spawn #$(file-append socat "/bin/socat")
                                        '("socat" "FD:0" "FD:1")
                                        #:input app #:output host)
                                 (close-port host)
                                 (close-port app)
                                 (loop #f))
                                (else
                                 (close-port host)
                                 (take (next-session-host 10)))))))
                     ((memv server (reaped))
                      (let ((host (or waiting (next-session-host 10))))
                        (when host
                          (close-port host))))
                     (else (loop waiting)))))
           (close-port unix)))

       (sigaction SIGPIPE SIG_IGN)
       (let loop ()
         (let ((first (next-session-host #f)))
           (when first
             (catch #t
               (lambda ()
                 (run-session first))
               (lambda arguments
                 (format (current-error-port) "session failed: ~s~%"
                         arguments)))))
         (loop))))))

(define (user-groups user)
  ;; Build-side: the names of the groups USER is a member of.
  #~(begin
      (setgrent)
      (let loop ((groups '()))
        (let ((group (getgrent)))
          (cond ((not group)
                 (endgrent)
                 groups)
                ((member #$user (group:mem group))
                 (loop (cons (group:name group) groups)))
                (else (loop groups)))))))

(define (window-session-shepherd-service config)
  (let ((user (window-session-configuration-user config)))
    (list (agent-shepherd-service '(window-session)
                                  "Run window sessions for the host."
                                  (window-session-program config)
                                  user "/var/log/window-session.log" #t))))

(define window-session-service-type
  (service-type
   (name 'window-session)
   (extensions
    (list (service-extension shepherd-root-service-type
                             window-session-shepherd-service)
          ;; It reads the token from the firmware configuration.
          (service-extension kernel-module-loader-service-type
                             (const '("qemu_fw_cfg")))))
   (description
    "Run a command as a user whenever the host opens the guest's windows,
and show its windows on the host through waypipe over vsock.")))


;;;
;;; Transfers.
;;;
;;; The host copies files into the user's inbox directory and out of their
;;; outbox directory, and text into and out of the user's Wayland clipboard.
;;; It dials the guest's vsock port, both sides prove they know the
;;; compartment's token (see %handshake), and the host sends a request line:
;;;
;;;   in        then a tar stream; the guest answers "ok", "ok skipped: NAMES"
;;;             for names the inbox has already, or "error" and why
;;;   out       the guest answers with a tar stream of the outbox
;;;   clip-in   then up to 1 MiB of text; the guest answers "ok" or "error"
;;;   clip-out  the guest answers "ok" and up to 1 MiB of text, or "error"
;;;
;;; Whichever end receives a tar stream spools it, lists it to enforce the
;;; limits, unpacks it into a new directory next to the target, accepts only
;;; directories and files with a single link there, and moves what it holds
;;; into the target without replacing anything.  The guest names no paths and
;;; starts nothing.
;;;

(define %transfers-port
  ;; The vsock port a guest's transfers agent listens on.
  4002)

(define %transfers
  ;; Definitions for moving files as tar streams and bounded text, for a
  ;; program that also has %handshake and uses (ice-9 binary-ports), (ice-9
  ;; format), (ice-9 ftw), (ice-9 match), (ice-9 rdelim), (rnrs bytevectors),
  ;; (srfi srfi-1) and (system foreign).  A signal removes the staging
  ;; directory and exits.
  #~(begin
      (define %tar #$(file-append tar "/bin/tar"))

      ;; Bytes in a stream, and in the files it holds.
      (define %transfer-limit (expt 2 30))

      (define %entry-limit 100000)

      ;; Bytes of clipboard text.
      (define %clipboard-limit (expt 2 20))

      ;; Seconds a stream may stall, and seconds for listing an archive.
      (define %transfer-timeout 30)
      (define %listing-timeout 120)

      (define staging #f)

      (define (printable text)
        ;; TEXT with anything but printable ASCII replaced, for a terminal.
        (string-map (lambda (char)
                      (if (char<=? #\space char #\~) char #\?))
                    text))

      (define (entries directory)
        (or (scandir directory
                     (lambda (name)
                       (not (member name '("." "..")))))
            '()))

      (define (remove-tree file)
        (let ((status (false-if-exception (lstat file))))
          (when status
            (if (eq? 'directory (stat:type status))
                (begin
                  (false-if-exception (chmod file #o700))
                  (for-each (lambda (name)
                              (remove-tree (string-append file "/" name)))
                            (entries file))
                  (false-if-exception (rmdir file)))
                (false-if-exception (delete-file file))))))

      (for-each (lambda (signal)
                  (sigaction signal
                    (lambda _
                      (when staging
                        (remove-tree staging))
                      (primitive-exit 1))))
                (list SIGINT SIGTERM SIGHUP))

      ;; Writes that block for too long end the transfer.
      (sigaction SIGALRM
        (lambda _
          (throw 'transfer-stalled)))

      (define (read-limited port limit seconds)
        "Return what PORT sends until it closes as a bytevector, or #f if it is
more than LIMIT bytes or takes longer than SECONDS."
        ;; Unbuffered, every read would be a byte.
        (setvbuf port 'block 65536)
        (call-with-values open-bytevector-output-port
          (lambda (output get-bytes)
            (let loop ((size 0) (deadline (+ (now) seconds)))
              (cond ((> size limit) #f)
                    ((not (readable? port (- deadline (now)))) #f)
                    (else
                     (match (get-bytevector-some port)
                       ((? eof-object?) (get-bytes))
                       (bytes
                        (put-bytevector output bytes)
                        (loop (+ size (bytevector-length bytes))
                              deadline)))))))))

      (define (receive-spool port directory)
        "Write what PORT sends until it closes to a new, unlinked file in
DIRECTORY; return that file's port, or why it failed."
        (let* ((name  (string-copy (string-append directory
                                                  "/.compartment-XXXXXX")))
               (spool (mkstemp! name)))
          (delete-file name)
          (setvbuf port 'block 65536)
          (let loop ((size 0))
            (cond ((> size %transfer-limit)
                   (close-port spool)
                   "it is larger than 1 GiB")
                  ((not (readable? port %transfer-timeout))
                   (close-port spool)
                   "it stalled")
                  (else
                   (match (get-bytevector-some port)
                     ((? eof-object?)
                      (force-output spool)
                      spool)
                     (bytes
                      (put-bytevector spool bytes)
                      (loop (+ size (bytevector-length bytes))))))))))

      (define (listing-problem spool)
        "Return why the archive in SPOOL is refused, or #f.  It has to be an
uncompressed tar archive of at most %entry-limit entries whose sizes add up to
at most %transfer-limit, listed within %listing-timeout seconds."
        (seek spool 257 SEEK_SET)
        (if (not (equal? (get-bytevector-n spool 5) (string->utf8 "ustar")))
            "it is not an uncompressed tar archive"
            (match (pipe)
              ((input . output)
               (seek spool 0 SEEK_SET)
               (let* ((null     (open-output-file "/dev/null"))
                      (pid      (spawn %tar
                                       '("tar" "--list" "--verbose"
                                         "--numeric-owner"
                                         "--quoting-style=escape"
                                         "--file" "-")
                                       #:input spool #:output output
                                       #:error null))
                      (deadline (+ (now) %listing-timeout))
                      (line     (make-string 4096)))
                 (close-port output)
                 (close-port null)
                 (set-port-encoding! input "ISO-8859-1")
                 (let* ((problem
                         (let loop ((count 0) (size 0))
                           (define (next length)
                             ;; The size is the third field; devices have
                             ;; none that counts.
                             (match (string-tokenize (substring line 0 length))
                               ((_ _ size* . _)
                                (loop (+ count 1)
                                      (+ size (or (string->number size*) 0))))
                               (_ (loop (+ count 1) size))))

                           (cond ((> count %entry-limit)
                                  (format #f "it has more than ~a entries"
                                          %entry-limit))
                                 ((> size %transfer-limit)
                                  "its files add up to more than 1 GiB")
                                 ((not (or (char-ready? input)
                                           (readable? input
                                                      (- deadline (now)))))
                                  "listing it took too long")
                                 (else
                                  (match (%read-delimited! "\n" line #t input)
                                    (((? eof-object?) . 0) #f)
                                    (((? eof-object?) . length)
                                     (next length))
                                    ((#f . _)
                                     "a line of its listing is too long")
                                    ((_ . length)
                                     (next length)))))))
                        (_       (when problem
                                   (kill pid SIGKILL)))
                        (status  (cdr (waitpid pid))))
                   (close-port input)
                   (or problem
                       (and (not (eqv? 0 (status:exit-val status)))
                            "it is not a complete tar archive"))))))))

      (define (odd-entry directory)
        ;; The first name below DIRECTORY that is neither a directory nor a
        ;; file with a single link, or #f.
        (let walk ((relative #f))
          (any (lambda (name)
                 (let* ((relative (if relative
                                      (string-append relative "/" name)
                                      name))
                        (file     (string-append directory "/" relative))
                        (status   (lstat file)))
                   (case (stat:type status)
                     ((directory)
                      (chmod file (logior #o700 (stat:perms status)))
                      (walk relative))
                     ((regular)
                      (and (> (stat:nlink status) 1) relative))
                     (else relative))))
               (entries (if relative
                            (string-append directory "/" relative)
                            directory)))))

      (define renameat2
        (pointer->procedure int (dynamic-func "renameat2" (dynamic-link))
                            (list int '* int '* unsigned-int)
                            #:return-errno? #t))

      (define (move-entries directory target)
        ;; Move what DIRECTORY holds into TARGET without replacing anything;
        ;; return why it failed or #f, and the names TARGET has already.
        (let loop ((names (entries directory)) (skipped '()))
          (match names
            (() (values #f (reverse skipped)))
            ((name . rest)
             (call-with-values
                 (lambda ()
                   (renameat2 -100 ;AT_FDCWD
                              (string->pointer
                               (string-append directory "/" name))
                              -100
                              (string->pointer (string-append target "/" name))
                              1)) ;RENAME_NOREPLACE
               (lambda (result errno)
                 (cond ((zero? result) (loop rest skipped))
                       ((= errno EEXIST) (loop rest (cons name skipped)))
                       (else
                        (values (string-append "cannot move " (printable name)
                                               ": " (strerror errno))
                                (reverse skipped))))))))))

      (define (unpack spool target)
        "Unpack the archive in SPOOL, checked with 'listing-problem', into
TARGET, a directory or a free name; return why it failed or #f, and the names
left out because TARGET has them already."
        (catch 'system-error
          (lambda ()
            (let ((type (false-if-exception (stat:type (lstat target)))))
              (if (and type (not (eq? type 'directory)))
                  (values (string-append (printable target)
                                         " is not a directory")
                          '())
                  (let ((directory (mkdtemp (string-append
                                             (dirname target) "/."
                                             (basename target) "-XXXXXX"))))
                    (set! staging directory)
                    (dynamic-wind
                      (const #t)
                      (lambda ()
                        (seek spool 0 SEEK_SET)
                        (let* ((null   (open-output-file "/dev/null"))
                               (pid    (spawn %tar
                                              (list "tar" "--extract"
                                                    "--file" "-"
                                                    "--directory" directory
                                                    "--no-same-owner"
                                                    "--no-same-permissions")
                                              #:input spool #:output null
                                              #:error null))
                               (status (cdr (waitpid pid))))
                          (close-port null)
                          (cond ((not (eqv? 0 (status:exit-val status)))
                                 (values "unpacking failed" '()))
                                ((odd-entry directory)
                                 => (lambda (name)
                                      (values (string-append
                                               (printable name)
                                               ": not a directory or a file \
with a single link")
                                              '())))
                                (else
                                 (unless type
                                   (mkdir target #o700))
                                 (move-entries directory target)))))
                      (lambda ()
                        (remove-tree directory)
                        (set! staging #f)))))))
          (lambda arguments
            (values (strerror (system-error-errno arguments)) '()))))

      (define (odd-files directory name)
        ;; The names below NAME in DIRECTORY, NAME included, that are neither
        ;; directories nor regular files, relative to DIRECTORY.
        (let walk ((relative name))
          (let ((file (string-append directory "/" relative)))
            (case (stat:type (lstat file))
              ((directory)
               (append-map (lambda (entry)
                             (walk (if (string=? relative ".")
                                       entry
                                       (string-append relative "/" entry))))
                           (entries file)))
              ((regular) '())
              (else (list relative))))))

      (define (send-files port files)
        "Write a tar stream of FILES, (DIRECTORY . NAME) pairs, to PORT, without
links and special files; return why it failed or #f, and the names left out."
        (let ((left-out (append-map (match-lambda
                                      ((directory . name)
                                       (odd-files directory name)))
                                    files)))
          (match (pipe)
            ((input . output)
             (let ((pid (spawn %tar
                               (append
                                (list "tar" "--create" "--file" "-"
                                      "--hard-dereference" "--no-wildcards"
                                      "--anchored")
                                (map (lambda (name)
                                       (string-append "--exclude=./" name))
                                     left-out)
                                (append-map
                                 (match-lambda
                                   ((directory . name)
                                    (list (string-append "--directory="
                                                         directory)
                                          (string-append "./" name))))
                                 files))
                               #:output output)))
               (close-port output)
               (let ((problem
                      (catch 'transfer-stalled
                        (lambda ()
                          (let loop ()
                            (match (get-bytevector-some input)
                              ((? eof-object?) #f)
                              (bytes
                               (alarm %transfer-timeout)
                               (put-bytevector port bytes)
                               (alarm 0)
                               (loop)))))
                        (lambda _
                          "it stalled"))))
                 (when problem
                   (kill pid SIGKILL))
                 (close-port input)
                 (let ((status (cdr (waitpid pid))))
                   (values (or problem
                               (and (not (eqv? 0 (status:exit-val status)))
                                    "packing failed"))
                           left-out))))))))))

(define-record-type* <transfers-configuration>
  transfers-configuration make-transfers-configuration
  transfers-configuration?
  ;; Files arrive in ~/inbox of this user and leave from ~/outbox, and text
  ;; goes in and out of their Wayland clipboard.
  (user       transfers-configuration-user)       ;string
  ;; 'compartment-system' turns it off for (display 'windows), where waypipe
  ;; carries the clipboard.
  (clipboard? transfers-configuration-clipboard?
              (default #t)))

(define (transfers-program config)
  (program-file
   "transfers"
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
                      (system foreign))

         #$%vsock
         #$%handshake
         #$%host-connections
         #$%transfers

         (define token
           (let ((token (getenv "COMPARTMENT_TOKEN")))
             (unsetenv "COMPARTMENT_TOKEN")
             token))

         (define home (getenv "HOME"))
         (define inbox (string-append home "/inbox"))
         (define outbox (string-append home "/outbox"))

         (define (log format-string . arguments)
           (format (current-error-port) "~?~%" format-string arguments)
           (force-output (current-error-port)))

         (for-each (lambda (directory)
                     (unless (false-if-exception (lstat directory))
                       (mkdir directory #o700)))
                   (list inbox outbox))

         ;; Staging directories a kill left behind.
         (for-each (lambda (name)
                     (when (string-prefix? ".inbox-" name)
                       (remove-tree (string-append home "/" name))))
                   (entries home))

         (define listener (vsock-listen #$%transfers-port))

         (define (read-request port)
           ;; The request line, if it comes within two seconds.
           (let ((deadline (+ (now) 2)))
             (let loop ((chars '()))
               (and (< (length chars) 10)
                    (readable? port (- deadline (now)))
                    (match (read-char port)
                      (#\newline (list->string (reverse chars)))
                      ((? char? char) (loop (cons char chars)))
                      (_ #f))))))

         (define (reply port text)
           (display text port)
           (newline port)
           (force-output port))

         (define (receive port)
           ;; Unpack what PORT sends into the inbox; return the answer.
           (match (receive-spool port home)
             ((? string? problem)
              (string-append "error " problem))
             (spool
              (let ((problem (listing-problem spool)))
                (if problem
                    (begin
                      (close-port spool)
                      (string-append "error " problem))
                    (call-with-values (lambda ()
                                        (unpack spool inbox))
                      (lambda (problem skipped)
                        (close-port spool)
                        (cond (problem (string-append "error " problem))
                              ((null? skipped) "ok")
                              (else
                               (string-append
                                "ok skipped: "
                                (string-join (map printable skipped)
                                             ", ")))))))))))

         (define (send port)
           (call-with-values
               (lambda ()
                 (send-files port (map (lambda (name)
                                         (cons outbox name))
                                       (entries outbox))))
             (lambda (problem left-out)
               (for-each (lambda (name)
                           (log "left out of the outbox: ~a" name))
                         left-out)
               (when problem
                 (log "sending the outbox: ~a" problem)))))

         (define (session)
           ;; The user's Wayland session as (RUNTIME-DIRECTORY . SOCKET), or
           ;; #f.
           (any (lambda (name)
                  (let ((directory (string-append "/run/user/" name)))
                    (and (false-if-exception
                          (= (getuid) (stat:uid (lstat directory))))
                         (any (lambda (socket)
                                (and (string-prefix? "wayland-" socket)
                                     (eq? 'socket
                                          (stat:type
                                           (lstat (string-append
                                                   directory "/" socket))))
                                     (cons directory socket)))
                              (entries directory)))))
                (entries "/run/user")))

         (define (session-environment session)
           (match session
             ((runtime . display)
              (list (string-append "XDG_RUNTIME_DIR=" runtime)
                    (string-append "WAYLAND_DISPLAY=" display)
                    (string-append "HOME=" home)))))

         (define no-session
           (string-append "error " (getenv "USER")
                          " has no Wayland session"))

         (define (clipboard-in port)
           ;; Put what PORT sends on the clipboard; return the answer.
           (let ((text (read-limited port %clipboard-limit %transfer-timeout))
                 (session (session)))
             (cond ((not text) "error the text is over 1 MiB, or stalled")
                   ((not session) no-session)
                   (else
                    (match (pipe)
                      ((input . output)
                       (let* ((null (open-output-file "/dev/null"))
                              (pid  (spawn #$(file-append wl-clipboard
                                                          "/bin/wl-copy")
                                           '("wl-copy" "--type"
                                             "text/plain;charset=utf-8")
                                           #:input input #:output null
                                           #:error null
                                           #:environment
                                           (session-environment session))))
                         (close-port input)
                         (close-port null)
                         (put-bytevector output text)
                         (close-port output)
                         (if (eqv? 0 (status:exit-val (cdr (waitpid pid))))
                             "ok"
                             "error wl-copy failed"))))))))

         (define (clipboard-out port)
           ;; Answer with the clipboard's text.
           (match (session)
             (#f (reply port no-session))
             (session
              (match (list (pipe) (pipe))
                (((input . output) (errors . error-output))
                 (let* ((null (open-input-file "/dev/null"))
                        (pid  (spawn #$(file-append wl-clipboard
                                                    "/bin/wl-paste")
                                     '("wl-paste" "--no-newline"
                                       "--type" "text")
                                     #:input null #:output output
                                     #:error error-output
                                     #:environment
                                     (session-environment session))))
                   (for-each close-port (list null output error-output))
                   (let ((text (read-limited input %clipboard-limit 5)))
                     (unless text
                       (kill pid SIGKILL))
                     (let ((message (get-string-all errors))
                           (status  (status:exit-val (cdr (waitpid pid)))))
                       (for-each close-port (list input errors))
                       (cond ((not text)
                              (reply port "error the clipboard's text is \
over 1 MiB, or wl-paste stalled"))
                             ((eqv? 0 status)
                              (reply port "ok")
                              (put-bytevector port text)
                              (force-output port))
                             ;; An empty clipboard, or one without text.
                             ((or (string-contains message "Nothing is copied")
                                  (string-contains message "No suitable type"))
                              (reply port "ok"))
                             (else
                              (reply port
                                     (string-append
                                      "error wl-paste failed: "
                                      (printable
                                       (car (string-split message
                                                          #\newline)))))))))))))))

         (define (serve port)
           (match (read-request port)
             ("in" (reply port (receive port)))
             ("out" (send port))
             ((or "clip-in" "clip-out")
              (=> skip)
              (if #$(transfers-configuration-clipboard? config)
                  (skip)
                  (reply port "error the clipboard goes through its windows")))
             ("clip-in" (reply port (clipboard-in port)))
             ("clip-out" (clipboard-out port))
             (_ #f)))

         (sigaction SIGPIPE SIG_IGN)
         (unless (token? token)
           (error "the compartment's token is malformed"))
         (let loop ()
           (let ((port (next-host listener
                                  (lambda (port)
                                    (guest-check port token "transfers" 2))
                                  #f)))
             (when port
               (catch #t
                 (lambda ()
                   (serve port))
                 (lambda arguments
                   (alarm 0)
                   (log "transfer failed: ~s" arguments)))
               (close-port port)))
           (loop))))))

(define (transfers-shepherd-service config)
  (list (agent-shepherd-service '(transfers)
                                "Copy files and text for the host."
                                (transfers-program config)
                                (transfers-configuration-user config)
                                "/var/log/transfers.log" #f)))

(define transfers-service-type
  (service-type
   (name 'transfers)
   (extensions
    (list (service-extension shepherd-root-service-type
                             transfers-shepherd-service)
          ;; It reads the token from the firmware configuration.
          (service-extension kernel-module-loader-service-type
                             (const '("qemu_fw_cfg")))))
   (description
    "Let the host copy files into a user's @file{~/inbox} directory and out of
their @file{~/outbox} directory, and text into and out of their Wayland
clipboard, over vsock.")))
