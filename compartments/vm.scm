(define-module (compartments vm)
  #:use-module (gnu bootloader)
  #:use-module (gnu bootloader grub)
  #:use-module (gnu packages base)
  #:use-module ((gnu packages gl) #:select (mesa))
  #:use-module (gnu packages glib)
  #:use-module (gnu packages gnupg)
  #:use-module (gnu packages guile)
  #:use-module (gnu packages linux)
  #:use-module (gnu packages package-management)
  #:use-module (gnu packages sqlite)
  #:use-module ((gnu packages video) #:select (intel-media-driver))
  #:use-module (gnu packages virtualization)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services networking)
  #:use-module (gnu services shepherd)
  #:use-module (gnu services sysctl)
  #:use-module (gnu system)
  #:use-module (gnu system file-systems)
  #:use-module (guix describe)
  #:use-module (guix diagnostics)
  #:use-module (guix gexp)
  #:use-module (guix i18n)
  #:use-module (guix modules)
  #:use-module (guix packages)
  #:use-module ((guix self) #:select (make-config.scm))
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (compartments guest)
  #:use-module (compartments levels)
  #:use-module (compartments packages)
  #:use-module (compartments records)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-34)
  #:re-export (compartments-configuration
               compartments-configuration?
               compartments-configuration-level
               compartments-configuration-role
               compartments-configuration-compartments

               compartment
               compartment?
               compartment-name
               compartment-operating-system
               compartment-memory
               compartment-cpus
               compartment-state-size
               compartment-state-mount-point
               compartment-vsock-cid
               compartment-upstream
               compartment-firewall-rules
               compartment-tunnel
               compartment-writable-store?
               compartment-level
               compartment-exceptions
               compartment-graphics
               compartment-video?
               compartment-display
               compartment-sound?
               compartment-microphone?
               compartment-usb-devices
               compartment-transfers
               compartment-auto-start?
               compartment-idle-stop

               tunnel
               tunnel?
               tunnel-interface
               tunnel-name-server)
  #:export (compartment-address
            compartment-system
            compartment-links-program
            compartment-launcher
            usb-device-ids
            %usb-bus
            %links-namespace
            %display-group))

;;;
;;; Links.
;;;
;;; A compartment and its upstream share a point-to-point /30.  Its third
;;; octet is the compartment's position in the list, so every link gets its
;;; own network and no two compartments share one.
;;;

(define (link-number compartment compartments)
  (+ 1 (list-index (lambda (other)
                     (string=? (compartment-name other)
                               (compartment-name compartment)))
                   compartments)))

(define (compartment-address compartment compartments)
  "Return the address COMPARTMENT has on the link to its upstream."
  (format #f "10.137.~a.2" (link-number compartment compartments)))

(define (compartment-gateway compartment compartments)
  (format #f "10.137.~a.1" (link-number compartment compartments)))

(define (link-mac compartment compartments side)
  (format #f "52:54:00:~2,'0x:00:~2,'0x"
          (link-number compartment compartments) side))

(define (upstream-compartment compartment compartments)
  "Return the compartment that routes for COMPARTMENT, or #f."
  (let ((upstream (compartment-upstream compartment)))
    (and (string? upstream)
         (or (find (lambda (other)
                     (string=? (compartment-name other) upstream))
                   compartments)
             (error "compartment names an unknown upstream"
                    (compartment-name compartment) upstream)))))

(define (downstream-compartments compartment compartments)
  (filter (lambda (other)
            (equal? (compartment-upstream other)
                    (compartment-name compartment)))
          compartments))

(define (router-ruleset egress resolver downstreams)
  "Return the nftables rules of a compartment that routes for others: they
reach what lies beyond EGRESS, an interface name, and nothing else, not each
other and not the router.  RESOLVER is where their DNS queries go.  Both are
#f for a compartment that has nowhere to route to.  DOWNSTREAMS lists
(INTERFACE NAME RULES) for each compartment routed for; RULES is its
'firewall-rules' field."
  (define (forward-rule downstream)
    (match downstream
      ((interface name #f)
       (format #f "    iifname ~s oifname ~s accept\n" interface egress))
      ((interface name rules)
       (format #f "    iifname ~s oifname ~s jump from-~a\n"
               interface egress name))))

  (define (rules-chain downstream)
    (match downstream
      ((interface name #f) "")
      ((interface name rules)
       (format #f "  chain from-~a {\n~{    ~a\n~}  }\n" name rules))))

  (define interfaces
    (format #f "{ ~{~s~^, ~} }" (map first downstreams)))

  (plain-file "nftables.conf"
              (string-append "flush ruleset
table inet compartments {
"
                             (if egress
                                 (format #f "  chain prerouting {
    type nat hook prerouting priority dstnat;
    iifname ~a meta nfproto ipv4 udp dport 53 dnat ip to ~a
    iifname ~a meta nfproto ipv4 tcp dport 53 dnat ip to ~a
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname ~s masquerade
  }
" interfaces resolver interfaces resolver egress)
                                 "")
                             (string-concatenate (map rules-chain downstreams))
                             "  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
"
                             (if egress
                                 (string-concatenate
                                  (map forward-rule downstreams))
                                 "")
                             "  }
  chain input {
    type filter hook input priority filter; policy drop;
    iifname \"lo\" accept
    ct state established,related accept
  }
}
")))

;; static-networking-service-type is not used here: its wait for a device
;; fails when another link changes state meanwhile, which links do at boot.
(define (links-shepherd-service addresses gateway)
  "Return a service that assigns ADDRESSES, a list of (DEVICE . CIDR) pairs,
and routes everything else through GATEWAY unless it is #f."
  (shepherd-service
   (provision '(networking))
   (requirement '(udev))
   (documentation "Configure the links to other compartments.")
   (start #~(lambda _
              (define ip #$(file-append iproute "/sbin/ip"))

              (define (run . arguments)
                (unless (zero? (apply system* ip arguments))
                  (error "ip failed" arguments)))

              (for-each (lambda (address)
                          (let ((device (car address)))
                            (let loop ((attempts 300))
                              (unless (file-exists?
                                       (string-append "/sys/class/net/" device))
                                (when (zero? attempts)
                                  (error "no such network device" device))
                                (sleep 0.1)
                                (loop (- attempts 1))))
                            (run "address" "add" (cdr address) "dev" device)
                            (run "link" "set" device "up")))
                        '#$addresses)
              (when #$gateway
                (run "route" "add" "default" "via" #$gateway))
              #t))
   (stop #~(const #f))))

(define (network-services compartment compartments)
  "Return the services that configure COMPARTMENT's side of its links."
  (let* ((upstream    (compartment-upstream compartment))
         (downstreams (downstream-compartments compartment compartments))
         (tunnel      (compartment-tunnel compartment))
         ;; The upstream interface, when there is one, is always eth0.
         (first-down  (if upstream 1 0))
         (gateway     (cond ((eq? upstream 'host) "10.0.2.2")
                            ((upstream-compartment compartment compartments)
                             (compartment-gateway compartment compartments))
                            (else #f)))
         ;; QEMU's user-mode network resolves at 10.0.2.3; a routing
         ;; compartment redirects DNS sent to it, so the gateway will do.
         (resolver    (if (eq? upstream 'host) "10.0.2.3" gateway)))
    (if (and (not upstream) (null? downstreams))
        '()
        (append
         (list (simple-service
                'links shepherd-root-service-type
                (list (links-shepherd-service
                       (append
                        (cond ((eq? upstream 'host)
                               '(("eth0" . "10.0.2.15/24")))
                              (upstream
                               `(("eth0" . ,(string-append
                                             (compartment-address
                                              compartment compartments)
                                             "/30"))))
                              (else '()))
                        (map (lambda (downstream index)
                               (cons (format #f "eth~a" index)
                                     (string-append
                                      (compartment-gateway downstream
                                                           compartments)
                                      "/30")))
                             downstreams
                             (iota (length downstreams) first-down)))
                       gateway)))
               (simple-service
                'resolver etc-service-type
                `(("resolv.conf"
                   ,(plain-file "resolv.conf"
                                (if resolver
                                    (string-append "nameserver " resolver "\n")
                                    ""))))))
         (if (null? downstreams)
             '()
             (list (simple-service 'forwarding sysctl-service-type
                                   '(("net.ipv4.ip_forward" . "1")))
                   (service nftables-service-type
                            (nftables-configuration
                             (ruleset
                              (router-ruleset
                               (cond (tunnel
                                      (tunnel-interface tunnel))
                                     (upstream "eth0")
                                     (else #f))
                               (if tunnel
                                   (tunnel-name-server tunnel)
                                   resolver)
                               (map (lambda (downstream index)
                                      (list (format #f "eth~a" index)
                                            (compartment-name downstream)
                                            (compartment-firewall-rules
                                             downstream)))
                                    downstreams
                                    (iota (length downstreams)
                                          first-down))))))))))))


;;;
;;; Writable store.
;;;
;;; The guest overlays the store it is given with a directory on its state
;;; volume and runs its own build daemon.  The daemon has to know the items
;;; underneath, so the launcher hands the guest a database that lists them.
;;;

(define %store-database-argument
  ;; Kernel argument that names the database of the store the guest is given.
  "compartment.store-database=")

(define (store-database os)
  "Return a store database in which the closure of OS is registered."
  (computed-file
   "store-database"
   (with-extensions (append-map
                     (lambda (package)
                       (cons package
                             (map second
                                  (package-transitive-propagated-inputs
                                   package))))
                     (list guile-gcrypt guile-sqlite3))
     (with-imported-modules `(,@(source-module-closure
                                 '((guix store database)
                                   (guix build store-copy))
                                 #:select?
                                 (lambda (name)
                                   (and (memq (first name) '(guix gnu))
                                        (not (member name '((guix config)
                                                            (guix git)))))))
                              ((guix config) => ,(make-config.scm)))
       #~(begin
           (use-modules (guix build store-copy)
                        (guix store database)
                        (srfi srfi-19))
           (parameterize ((sql-schema
                           #$(local-file
                              (search-path %load-path
                                           "guix/store/schema.sql"))))
             (with-database #$output db
               #:wal-mode? #f
               (register-items db
                               (call-with-input-file "graph"
                                 read-reference-graph)
                               #:registration-time
                               (make-time time-utc 0 1)))))))
   #:options `(#:references-graphs (("graph" ,os)))))

(define (writable-store-program state)
  "Return a program that makes the guest's store writable, keeping what the
guest adds under STATE."
  (program-file
   "writable-store"
   (with-imported-modules '((guix build utils))
     #~(begin
         (use-modules (guix build utils)
                      (ice-9 ftw)
                      (ice-9 popen)
                      (ice-9 rdelim)
                      (srfi srfi-1))

         (define mount #$(file-append util-linux "/bin/mount"))
         (define sqlite #$(file-append sqlite "/bin/sqlite3"))

         (define base (string-append #$state "/.guix"))
         (define upper (string-append base "/store"))
         (define work (string-append base "/work"))
         (define var (string-append base "/var"))
         (define database (string-append var "/db/db.sqlite"))
         (define seeded (string-append var "/db/seed"))

         (define seed
           ;; The database of the store underneath, named by the launcher.
           (any (lambda (argument)
                  (and (string-prefix? #$%store-database-argument argument)
                       (string-drop argument
                                    #$(string-length
                                       %store-database-argument))))
                (string-tokenize
                 (call-with-input-file "/proc/cmdline" read-line))))

         (define (sql . statements)
           ;; Run STATEMENTS on the database and return the lines they print.
           (let* ((pipe  (open-pipe* OPEN_READ sqlite database
                                     (string-join statements "\n")))
                  (lines (let loop ((lines '()))
                           (let ((line (read-line pipe)))
                             (if (eof-object? line)
                                 (reverse lines)
                                 (loop (cons line lines)))))))
             (unless (zero? (close-pipe pipe))
               (error "cannot update the store database"))
             lines))

         (for-each mkdir-p (list upper work (dirname database)))
         (chown upper 0 (group:gid (getgrnam "guixbuild")))
         (chmod upper #o1775)
         (invoke mount "-t" "overlay" "overlay" "-o"
                 (string-append "lowerdir=/gnu/store,upperdir=" upper
                                ",workdir=" work)
                 "/gnu/store")
         (invoke mount "--bind" var "/var/guix")

         ;; The store underneath changes when the host is reconfigured.
         (unless (and (file-exists? seeded)
                      (string=? seed (call-with-input-file seeded read-line)))
           (if (file-exists? database)
               (begin
                 (sql (string-append "ATTACH '" seed "' AS seed;")
                      "INSERT OR IGNORE INTO ValidPaths
  (path, hash, registrationTime, deriver, narSize)
  SELECT path, hash, registrationTime, deriver, narSize FROM seed.ValidPaths;"
                      "INSERT OR IGNORE INTO Refs (referrer, reference)
  SELECT a.id, b.id FROM seed.Refs r
  JOIN seed.ValidPaths sa ON sa.id = r.referrer
  JOIN seed.ValidPaths sb ON sb.id = r.reference
  JOIN ValidPaths a ON a.path = sa.path
  JOIN ValidPaths b ON b.path = sb.path;")
                 ;; Items that left the store underneath are gone, and what
                 ;; the guest built on them is broken: forget both, and
                 ;; delete the latter so that nothing keeps using it.
                 (let ((gone (remove file-exists?
                                     (sql "SELECT path FROM ValidPaths;"))))
                   (unless (null? gone)
                     (for-each
                      (lambda (item)
                        (when (false-if-exception (lstat item))
                          (delete-file-recursively item)))
                      (sql "CREATE TEMP TABLE gone (path TEXT PRIMARY KEY);"
                           (string-append
                            "INSERT INTO gone VALUES "
                            (string-join (map (lambda (item)
                                                (string-append "('" item "')"))
                                              gone)
                                         ",")
                            ";")
                           "CREATE TEMP TABLE broken AS
  WITH RECURSIVE broken (id) AS
    (SELECT id FROM ValidPaths WHERE path IN (SELECT path FROM gone)
     UNION
     SELECT r.referrer FROM Refs r JOIN broken b ON r.reference = b.id)
  SELECT id FROM broken;"
                           "SELECT path FROM ValidPaths
  WHERE id IN (SELECT id FROM broken);"
                           "DELETE FROM Refs
  WHERE referrer IN (SELECT id FROM broken)
     OR reference IN (SELECT id FROM broken);"
                           "DELETE FROM DerivationOutputs
  WHERE drv IN (SELECT id FROM broken);"
                           "DELETE FROM ValidPaths
  WHERE id IN (SELECT id FROM broken);"))
                     ;; "guix shell" caches profiles through links that are
                     ;; registered as roots; drop those that now dangle.
                     (let ((roots "/var/guix/gcroots/auto"))
                       (for-each
                        (lambda (root)
                          (let* ((root (string-append roots "/" root))
                                 (link (false-if-exception (readlink root))))
                            (when (and link
                                       (false-if-exception (lstat link))
                                       (not (file-exists? link)))
                              (delete-file link)
                              (delete-file root))))
                        (or (scandir roots
                                     (lambda (file)
                                       (not (member file '("." "..")))))
                            '()))))))
               (begin
                 (copy-file seed database)
                 (chmod database #o644)))
           (call-with-output-file seeded
             (lambda (port)
               (display seed port))))))))

(define %host-guix
  ;; The Guix this code runs from, with its channels.  A guest that runs the
  ;; same one finds most of what it needs in the store it is given.
  (delay (match (current-channels)
           (() guix)
           (channels (guix-for-channels channels)))))

(define (with-host-guix daemon)
  "Return DAEMON, a service; if it is the build daemon with the default Guix,
give it the host's instead."
  (if (and (eq? (service-kind daemon) guix-service-type)
           (eq? (guix-configuration-guix (service-value daemon)) guix))
      (service guix-service-type
               (guix-configuration
                (inherit (service-value daemon))
                (guix (force %host-guix))))
      daemon))

(define (writable-store-services state)
  (list (simple-service
         'writable-store shepherd-root-service-type
         (list (shepherd-service
                (provision '(writable-store))
                (requirement
                 (list (symbol-append 'file-system- (string->symbol state))))
                (one-shot? #t)
                (documentation "Overlay the store with the state volume.")
                (start #~(lambda _
                           (zero? (system* #$(writable-store-program
                                              state))))))))
        ;; The build daemon starts after user-processes.
        (simple-service 'writable-store-first user-processes-service-type
                        '(writable-store))))


;;;
;;; Guest system.
;;;

(define %power-button-program
  (program-file
   "power-button"
   #~(begin
       (use-modules (ice-9 binary-ports)
                    (ice-9 ftw)
                    (ice-9 rdelim)
                    (rnrs bytevectors)
                    (srfi srfi-1))

       (define (power-button)
         ;; The name of its event device, which the kernel may not have yet.
         (or (find (lambda (device)
                     (equal? "Power Button"
                             (false-if-exception
                              (call-with-input-file
                                  (string-append "/sys/class/input/" device
                                                 "/device/name")
                                read-line))))
                   (or (scandir "/sys/class/input"
                                (lambda (file)
                                  (string-prefix? "event" file)))
                       '()))
             (begin
               (sleep 1)
               (power-button))))

       (call-with-input-file (string-append "/dev/input/" (power-button))
         (lambda (port)
           (let loop ()
             ;; A struct input_event: the time, a type, a code and a value.
             (let ((event (get-bytevector-n port 24)))
               (when (and (= 1 (bytevector-u16-native-ref event 16)) ;EV_KEY
                          (= 116 (bytevector-u16-native-ref event 18)) ;KEY_POWER
                          (= 1 (bytevector-s32-native-ref event 20)))
                 ;; What the kernel sends it for Ctrl-Alt-Del.
                 (kill 1 SIGINT))
               (loop))))
         #:binary #t))))

(define %power-button-service
  ;; How the host shuts a guest down.  Ctrl-Alt-Del does nothing in a guest
  ;; whose compositor has the console.
  (simple-service
   'power-button shepherd-root-service-type
   (list (shepherd-service
          (provision '(power-button))
          (requirement '(udev))
          (documentation "Shut down when the host presses the power button.")
          (start #~(make-forkexec-constructor
                    (list #$%power-button-program)))
          (stop #~(make-kill-destructor))))))

(define* (compartment-system compartment
                             #:optional (compartments (list compartment)))
  "Return the operating system COMPARTMENT boots: its declared system with an
ephemeral root, a read-only store, a state volume unless it is disposable, and
the network configuration its place among COMPARTMENTS calls for."
  (let* ((os    (compartment-operating-system compartment))
         (state (and (compartment-state-size compartment)
                     (compartment-state-mount-point compartment)))
         (ours  (cons* "/" "/gnu/store" (if state (list state) '())))
         (user-services
          (map (lambda (user-service)
                 (if (eq? (service-kind user-service) transfers-service-type)
                     ;; Waypipe carries the clipboard of 'windows.
                     (service transfers-service-type
                              (transfers-configuration
                                (inherit (service-value user-service))
                                (clipboard?
                                 (eq? (compartment-display compartment)
                                      'desktop))))
                     user-service))
               (operating-system-user-services os))))
    (let ((session? (find (lambda (service)
                            (eq? (service-kind service)
                                 window-session-service-type))
                          (operating-system-user-services os)))
          (windows? (eq? (compartment-display compartment) 'windows)))
      (when (and windows? (not session?))
        (raise (formatted-message
                (G_ "compartment ~s: display 'windows needs a \
window-session-service-type service in its operating system")
                (compartment-name compartment))))
      (when (and session? (not windows?))
        (raise (formatted-message
                (G_ "compartment ~s: its operating system has a \
window-session-service-type service, which needs (display 'windows)")
                (compartment-name compartment)))))
    (when (find (lambda (service)
                  (eq? (service-kind service) transfers-service-type))
                (operating-system-user-services os))
      (when (eq? (compartment-transfers compartment) 'none)
        (raise (formatted-message
                (G_ "compartment ~s: its operating system has a \
transfers-service-type service, which needs transfers other than 'none")
                (compartment-name compartment))))
      (unless (compartment-vsock-cid compartment)
        (raise (formatted-message
                (G_ "compartment ~s: its operating system has a \
transfers-service-type service, which needs a vsock-cid")
                (compartment-name compartment)))))
    (operating-system
      (inherit os)
      (bootloader (bootloader-configuration
                    (bootloader grub-bootloader)
                    (targets '())))
      (initrd-modules (cons "virtiofs" (operating-system-initrd-modules os)))
      ;; net.ifnames=0 names interfaces eth0, eth1, ... in PCI slot order.
      (kernel-arguments (cons* "console=ttyS0" "net.ifnames=0"
                               (operating-system-user-kernel-arguments os)))
      (file-systems
       (append
        (list (file-system
                (mount-point "/")
                ;; A "root=" kernel argument would make the initrd wait for a
                ;; partition; the device comes from this record instead.
                (device "none")
                (type "tmpfs")
                (options "mode=0755")
                (check? #f))
              (file-system
                (mount-point "/gnu/store")
                (device "store")
                (type "virtiofs")
                (flags '(read-only))
                (needed-for-boot? #t)
                (check? #f)))
        (if state
            (list (file-system
                    (mount-point state)
                    (device (file-system-label "state"))
                    (type "ext4")
                    (create-mount-point? #t)))
            '())
        (remove (lambda (fs)
                  (member (file-system-mount-point fs) ours))
                (operating-system-file-systems os))))
      (services (append
                 (list (simple-service 'ephemeral-root activation-service-type
                                       ;; sshd expects it; a fresh root has none.
                                       #~(mkdir "/var/empty"))
                       %power-button-service)
                 (network-services compartment compartments)
                 (if (compartment-writable-store? compartment)
                     (append (writable-store-services state)
                             (map with-host-guix user-services))
                     ;; A read-only store has no use for a build daemon.
                     (remove (lambda (service)
                               (eq? (service-kind service) guix-service-type))
                             user-services)))))))


;;;
;;; Launcher.
;;;

(define (graphics-arguments compartment)
  "Return the QEMU arguments for COMPARTMENT's screen and input devices."
  (match (compartment-graphics compartment)
    (#f '())
    ('software
     '("-device" "virtio-vga"
       "-device" "virtio-keyboard-pci"
       "-device" "virtio-tablet-pci"))
    ('accelerated
     '("-device" "virtio-vga-gl"
       "-device" "virtio-keyboard-pci"
       "-device" "virtio-tablet-pci"))
    (level (error "unsupported compartment graphics" level))))

(define (compartment-qemu compartment user)
  "Return the QEMU package to run COMPARTMENT with; USER is the launcher's."
  ;; qemu-minimal has no virgl, GTK display, PipeWire or USB passthrough.
  (let ((devices? (or (compartment-sound? compartment)
                      (pair? (compartment-usb-devices compartment)))))
    (match (compartment-graphics compartment)
      ('accelerated (if (compartment-video? compartment) qemu/video qemu))
      ;; Without USER the launcher may run in a desktop session, on GTK.
      ('software (if (and user (not devices?)) qemu-minimal qemu))
      (#f (if devices? qemu qemu-minimal)))))

(define (usb-device-ids compartment)
  "Return COMPARTMENT's USB devices as (VENDOR PRODUCT) lists."
  (map (lambda (device)
         (match (string-split device #\:)
           ((vendor product) (list vendor product))))
       (compartment-usb-devices compartment)))

(define %usb-bus
  ;; For a program that uses (ice-9 ftw), (ice-9 rdelim) and (srfi srfi-1).
  #~(define (usb-bus vendor product)
      ;; The controller to put a device on.  QEMU's xHCI corrupts webcam
      ;; frames; EHCI takes only high speed, 480 Mbit/s.
      (define root "/sys/bus/usb/devices")

      (if (any (lambda (entry)
                 (define (attribute name)
                   (let ((file (string-append root "/" entry "/" name)))
                     (and (file-exists? file)
                          (call-with-input-file file read-line))))
                 (and (equal? (attribute "idVendor") vendor)
                      (equal? (attribute "idProduct") product)
                      (equal? (attribute "speed") "480")))
               (or (scandir root) '()))
          "ehci"
          "xhci")))

(define %links-namespace
  ;; Where "ip netns add compartments" puts the namespace links live in.
  "/var/run/netns/compartments")

(define %display-group
  ;; Its members may look at and listen to compartments the host runs.
  "compartments-display")

(define (display-bus-configuration user)
  "Return the configuration of the bus QEMU puts a compartment's screen and
sound on.  When USER is given, only USER owns names on it and root and members
of %display-group may connect; otherwise the bus is for whoever runs it."
  (plain-file "display-bus.conf"
              (string-append "<!DOCTYPE busconfig PUBLIC
 \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"
 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">
<busconfig>
  <!-- Required; the launcher passes the address that counts. -->
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context=\"default\">
    <allow send_destination=\"*\" eavesdrop=\"true\"/>
    <allow eavesdrop=\"true\"/>
"
                             (if user
                                 (format #f "    <allow user=\"root\"/>
    <allow group=\"~a\"/>
  </policy>
  <policy user=\"~a\">
    <allow own=\"*\"/>
" %display-group user)
                                 "    <allow own=\"*\"/>\n")
                             "  </policy>
</busconfig>
")))

(define (tap-name compartment compartments side)
  (format #f "c~a-~a" (link-number compartment compartments) side))

(define (compartment-links-program compartments)
  "Return a program that creates, in the network namespace it runs in, a
bridge and two TAP devices for each link between COMPARTMENTS.  Run it again
after adding a compartment; links that exist are left alone."
  (program-file
   "compartment-links"
   #~(begin
       (define ip #$(file-append iproute "/sbin/ip"))

       (define (run . arguments)
         (unless (zero? (apply system* ip arguments))
           (error "ip failed" arguments)))

       ;; Keep the namespace free of addresses, link-local ones included.
       (for-each (lambda (scope)
                   (call-with-output-file
                       (string-append "/proc/sys/net/ipv6/conf/" scope
                                      "/disable_ipv6")
                     (lambda (port)
                       (display "1" port))))
                 '("all" "default"))

       (for-each (lambda (link)
                   (let ((bridge (car link)))
                     (unless (zero? (system* ip "link" "show" bridge))
                       (run "link" "add" bridge "type" "bridge")
                       (for-each (lambda (tap)
                                   (run "tuntap" "add" tap "mode" "tap"
                                        "vnet_hdr")
                                   (run "link" "set" tap "master" bridge)
                                   (run "link" "set" tap "up"))
                                 (cdr link))
                       (run "link" "set" bridge "up"))))
                 '#$(filter-map
                     (lambda (compartment)
                       (and (upstream-compartment compartment compartments)
                            (list (format #f "c~a" (link-number compartment
                                                                compartments))
                                  (tap-name compartment compartments "up")
                                  (tap-name compartment compartments "dn"))))
                     compartments)))))

(define (compartment-taps compartment compartments)
  "Return the TAP devices COMPARTMENT attaches to, as (NETDEV . DEVICE) pairs."
  (let ((downstreams (downstream-compartments compartment compartments)))
    (append (if (upstream-compartment compartment compartments)
                (list (cons "up" (tap-name compartment compartments "up")))
                '())
            (map (lambda (downstream index)
                   (cons (format #f "down~a" index)
                         (tap-name downstream compartments "dn")))
                 downstreams
                 (iota (length downstreams))))))

(define (network-device-arguments compartment compartments)
  "Return the QEMU arguments for COMPARTMENT's network interfaces, less the
TAP back-ends, which the launcher opens.  PCI slots fix the interface order:
upstream first, then one per downstream."
  (let ((upstream    (compartment-upstream compartment))
        (downstreams (downstream-compartments compartment compartments)))
    (if (and (not upstream) (null? downstreams))
        '("-nic" "none")
        (append
         (cond ((eq? upstream 'host)
                '("-netdev" "user,id=up"
                  "-device" "virtio-net-pci,netdev=up,addr=0x10"))
               (upstream
                (list "-device"
                      (string-append "virtio-net-pci,netdev=up,addr=0x10,mac="
                                     (link-mac compartment compartments 2))))
               (else '()))
         (append-map (lambda (downstream index)
                       (list "-device"
                             (format #f "virtio-net-pci,netdev=down~a,\
addr=0x~x,mac=~a"
                                     index (+ #x11 index)
                                     (link-mac downstream compartments 1))))
                     downstreams
                     (iota (length downstreams)))))))

(define (closure-file os)
  "Return a file that lists the store items OS depends on, one per line."
  (computed-file
   "closure"
   #~(begin
       (use-modules (ice-9 rdelim)
                    (srfi srfi-1))

       (define lines
         (call-with-input-file "graph"
           (lambda (port)
             (let loop ((lines '()))
               (let ((line (read-line port)))
                 (if (eof-object? line)
                     lines
                     (loop (cons line lines))))))))

       ;; The graph names each item on a line of its own, and again wherever
       ;; another item refers to it.
       (call-with-output-file #$output
         (lambda (port)
           (for-each (lambda (item)
                       (display item port)
                       (newline port))
                     (delete-duplicates
                      (filter (lambda (line)
                                (string-prefix? "/gnu/store/" line))
                              lines))))))
   #:options `(#:references-graphs (("graph" ,os)))))

(define* (compartment-launcher compartment
                               #:key (compartments (list compartment)) user)
  "Return a program that runs COMPARTMENT in the foreground: it starts virtiofsd
for a store that holds the guest's closure only, creates the state volume on
first use and replaces itself with QEMU.  COMPARTMENTS is the whole set
COMPARTMENT is networked with; its links have to exist, see
'compartment-links-program'.  When USER is given and the program runs as root,
QEMU runs as USER.

Runtime files go to $COMPARTMENTS_RUNTIME_DIRECTORY (default /run/compartments)
and state volumes to $COMPARTMENTS_STATE_DIRECTORY (default
/var/lib/compartments), each under the compartment's name.  COMPARTMENT is
resolved against its own level, else 'med."
  (let* ((compartment (resolve-compartment compartment))
         (name   (compartment-name compartment))
         (os     (compartment-system compartment compartments))
         (memory (string-append (number->string (compartment-memory compartment))
                                "M"))
         (cid    (compartment-vsock-cid compartment))
         (accelerated? (eq? (compartment-graphics compartment) 'accelerated))
         (windows? (eq? (compartment-display compartment) 'windows))
         (token?  (or windows?
                      (not (eq? (compartment-transfers compartment) 'none))))
         (gl     (if accelerated? "on" "off"))
         (database (and (compartment-writable-store? compartment)
                        (store-database os))))
    (when (memq 'unset (list (compartment-video? compartment)
                             (compartment-display compartment)
                             (compartment-transfers compartment)))
      (error "unresolved compartment options" name))
    (program-file
     (string-append "compartment-" name)
     (with-imported-modules '((guix build utils))
       #~(begin
           (use-modules (guix build utils)
                        (ice-9 format)
                        (ice-9 ftw)
                        (ice-9 rdelim)
                        (rnrs bytevectors)
                        (srfi srfi-1)
                        (system foreign)
                        #$@(if token? '((ice-9 binary-ports)) '()))

           (define runtime-directory
             (or (getenv "COMPARTMENTS_RUNTIME_DIRECTORY") "/run/compartments"))
           (define run (string-append runtime-directory "/" #$name))
           (define state
             (string-append (or (getenv "COMPARTMENTS_STATE_DIRECTORY")
                                "/var/lib/compartments")
                            "/" #$name))
           ;; Not below RUN, where the VMM user could put a link in its place.
           (define view
             (string-append runtime-directory "/" #$name ".store"))
           (define socket (string-append run "/store.sock"))
           (define bus (string-append run "/display-bus.sock"))
           (define image (string-append state "/state.img"))

           (define libc (dynamic-link))
           (define ioctl
             (pointer->procedure int (dynamic-func "ioctl" libc)
                                 (list int unsigned-long '*)))
           (define setns
             (pointer->procedure int (dynamic-func "setns" libc)
                                 (list int int)))
           (define unshare
             (pointer->procedure int (dynamic-func "unshare" libc)
                                 (list int)))
           (define %mount
             (pointer->procedure int (dynamic-func "mount" libc)
                                 (list '* '* '* unsigned-long '*)))
           (define prctl
             (pointer->procedure int (dynamic-func "prctl" libc)
                                 (list int unsigned-long)))

           (define (wait-for-socket file)
             (let loop ((attempts 100))
               (unless (file-exists? file)
                 (when (zero? attempts)
                   (error "socket did not appear" file))
                 (usleep 100000)
                 (loop (- attempts 1)))))

           (define (mount source target type flags)
             (unless (zero? (%mount (string->pointer source)
                                    (string->pointer target)
                                    (string->pointer type)
                                    flags %null-pointer))
               (error "cannot mount" source target)))

           (define (enter-store-view directory)
             ;; Make DIRECTORY a store that holds the guest's closure and
             ;; nothing else, visible to this process only.  An unprivileged
             ;; user gets to mount by becoming root of a new user namespace.
             (let ((uid (getuid))
                   (gid (getgid)))
               (unless (zero? (unshare (if (zero? uid)
                                           #x20000 ;CLONE_NEWNS
                                           #x10020000))) ;and CLONE_NEWUSER
                 (error "cannot create a mount namespace"))
               (unless (zero? uid)
                 (call-with-output-file "/proc/self/setgroups"
                   (lambda (port) (display "deny" port)))
                 (call-with-output-file "/proc/self/gid_map"
                   (lambda (port) (format port "0 ~a 1" gid)))
                 (call-with-output-file "/proc/self/uid_map"
                   (lambda (port) (format port "0 ~a 1" uid)))))
             ;; MS_REC | MS_PRIVATE: keep these mounts out of the host's view.
             (mount "none" "/" "none" #x44000)
             (mkdir-p directory)
             (mount "none" directory "tmpfs" 0)
             (call-with-input-file #$(closure-file os)
               (lambda (port)
                 (let loop ()
                   (let ((item (read-line port)))
                     (unless (eof-object? item)
                       (let ((target (string-append directory "/"
                                                    (basename item))))
                         (case (stat:type (lstat item))
                           ((symlink)
                            (symlink (readlink item) target))
                           ((directory)
                            (mkdir target)
                            (mount item target "none" #x1000)) ;MS_BIND
                           (else
                            (close-port (open-output-file target))
                            (mount item target "none" #x1000))))
                       (loop))))))
             (let ((database #$database))
               (when database
                 (let ((target (string-append directory "/"
                                              (basename database))))
                   (close-port (open-output-file target))
                   (mount database target "none" #x1000)))))

           (define (enter-network-namespace file)
             (let ((fd (open-fdes file O_RDONLY)))
               (unless (zero? (setns fd #x40000000)) ;CLONE_NEWNET
                 (error "cannot enter network namespace" file))
               (close-fdes fd)))

           (define (open-tap device)
             ;; struct ifreq: the name, then IFF_TAP | IFF_NO_PI | IFF_VNET_HDR.
             (let ((fd    (open-fdes "/dev/net/tun" O_RDWR))
                   (ifreq (make-bytevector 40 0)))
               (bytevector-copy! (string->utf8 device) 0 ifreq 0
                                 (string-length device))
               (bytevector-u16-native-set! ifreq 16 #x5002)
               (unless (zero? (ioctl fd #x400454ca ;TUNSETIFF
                                     (bytevector->pointer ifreq)))
                 (error "cannot attach to TAP device" device))
               fd))

           (define account
             (and #$user (zero? (getuid)) (getpwnam #$user)))

           (define virtiofsd #$(file-append virtiofsd "/bin/virtiofsd"))
           (define qemu
             #$(file-append (compartment-qemu compartment user)
                            "/bin/qemu-system-x86_64"))

           (define on-bus?
             ;; Without a desktop session to open a window in, the screen
             ;; goes on a bus for a viewer to attach to.  Guest windows show
             ;; through their own channel, never on the guest's screen.
             #$(if (eq? (compartment-display compartment) 'windows)
                   #t
                   #~(and #$(->bool (compartment-graphics compartment))
                          (not (or (getenv "WAYLAND_DISPLAY")
                                   (getenv "DISPLAY"))))))

           (define sound-backend
             (cond ((and (getenv "XDG_RUNTIME_DIR")
                         (file-exists?
                          (string-append (getenv "XDG_RUNTIME_DIR")
                                         "/pipewire-0")))
                    "pipewire")
                   (on-bus? "dbus")
                   (else "none")))

           (define display-backend
             (cond (on-bus?
                    (string-append
                     "dbus,gl=" #$gl ",addr=unix:path=" bus
                     (if (and #$(compartment-sound? compartment)
                              (string=? sound-backend "dbus"))
                         ",audiodev=sound"
                         "")))
                   (#$(->bool (compartment-graphics compartment))
                    #$(string-append "gtk,gl=" gl))
                   (else "none")))

           (define sound-arguments
             ;; One stream plays; a second one records.
             (if #$(compartment-sound? compartment)
                 (list "-audiodev"
                       (string-append sound-backend ",id=sound")
                       "-device"
                       #$(string-append
                          "virtio-sound-pci,audiodev=sound,streams="
                          (if (compartment-microphone? compartment) "2" "1")))
                 '()))

           (mkdir-p run)
           (mkdir-p state)
           (chmod state #o700)

           (define state-size #$(compartment-state-size compartment))

           (when (and state-size (not (file-exists? image)))
             (invoke #$(file-append coreutils "/bin/truncate")
                     "-s" state-size image)
             (invoke #$(file-append e2fsprogs "/sbin/mkfs.ext4")
                     "-q" "-L" "state" image))

           ;; Sockets of a previous run would make QEMU fail to bind.
           (for-each (lambda (file)
                       (delete-file (string-append run "/" file)))
                     (scandir run (lambda (file)
                                    (string-suffix? ".sock" file))))

           (when account
             (chown run (passwd:uid account) (passwd:gid account))
             ;; The directory stays root's: the VMM user could put a link in
             ;; the image's place, which root would follow here.
             (chown state 0 (passwd:gid account))
             (chmod state #o710)
             (when state-size
               (chown image (passwd:uid account) (passwd:gid account))))

           ;; A token of a previous boot.
           (false-if-exception
            (delete-file (string-append run "/token")))

           ;; A new token for this boot, for the guest's agents on vsock.
           ;; QEMU, running as the account, and the display group read it;
           ;; without an account, only its owner.
           #$@(if token?
                  (list #~(let ((file (string-append run "/token")))
                            (let ((port (fdes->outport
                                         (open-fdes file
                                                    (logior O_WRONLY O_CREAT
                                                            O_EXCL)
                                                    #o400)))
                                  (bytes (call-with-input-file "/dev/urandom"
                                           (lambda (random)
                                             (get-bytevector-n random 32))
                                           #:binary #t)))
                              (for-each (lambda (byte)
                                          (format port "~2,'0x" byte))
                                        (bytevector->u8-list bytes))
                              ;; By port: the VMM user can replace the file.
                              (when account
                                (chown port (passwd:uid account)
                                       (group:gid
                                        (getgrnam #$%display-group)))
                                (chmod port #o440))
                              (close-port port))))
                  '())

           ;; virtiofsd serves one connection and exits when QEMU goes away.
           ;; It keeps root, which it needs to present the store's ownership.
           (when (zero? (primitive-fork))
             (enter-store-view view)
             (apply execl virtiofsd virtiofsd
                    "--socket-path" socket
                    "--shared-dir" view
                    "--readonly"
                    "--cache" "always"
                    ;; The view is one bind mount per item; the guest is to
                    ;; see a single file system.
                    "--no-announce-submounts"
                    (if account
                        (list "--socket-group"
                              (group:name (getgrgid (passwd:gid account))))
                        '())))

           (wait-for-socket socket)

           (when on-bus?
             (when (zero? (primitive-fork))
               (when account
                 (setgroups #())
                 (setgid (passwd:gid account))
                 (setuid (passwd:uid account)))
               ;; PR_SET_PDEATHSIG, SIGTERM: the bus goes when QEMU does.
               (prctl 1 15)
               (execl #$(file-append dbus "/bin/dbus-daemon") "dbus-daemon"
                      "--nofork" "--nopidfile"
                      (string-append "--config-file="
                                     #$(display-bus-configuration user))
                      (string-append "--address=unix:path=" bus)))
             (wait-for-socket bus))

           ;; Links live in their own network namespace when the host set one
           ;; up; otherwise they are expected in the current one.  QEMU stays
           ;; there, away from the host's network, unless its upstream is the
           ;; host.
           (define tap-arguments
             (let ((taps      '#$(compartment-taps compartment compartments))
                   (namespace #$%links-namespace))
               (if (null? taps)
                   '()
                   (begin
                     ;; Without it, attaching would create stray TAP devices
                     ;; in the host's namespace.
                     (when (and account (not (file-exists? namespace)))
                       (error "links namespace is missing" namespace))
                     (when (file-exists? namespace)
                       (enter-network-namespace namespace))
                     (let ((arguments
                            (append-map
                             (lambda (tap)
                               (list "-netdev"
                                     (format #f "tap,id=~a,fd=~a,vhost=on,\
vhostfd=~a"
                                             (car tap) (open-tap (cdr tap))
                                             (open-fdes "/dev/vhost-net"
                                                        O_RDWR))))
                             taps)))
                       (when (and #$(eq? (compartment-upstream compartment)
                                         'host)
                                  (file-exists? namespace))
                         (enter-network-namespace "/proc/1/ns/net"))
                       arguments)))))

           (when account
             ;; kvm for the hypervisor, video for the GPU's render node.
             (setgroups (list->vector
                         (map (lambda (group)
                                (group:gid (getgrnam group)))
                              '#$(if accelerated? '("kvm" "video") '("kvm")))))
             (setgid (passwd:gid account))
             (setuid (passwd:uid account)))

           ;; Guest video runs on the host's VA-API driver: Intel's, or Mesa's
           ;; for AMD.
           #$@(if (and accelerated? (compartment-video? compartment))
                  (list #~(setenv "LIBVA_DRIVERS_PATH"
                                  (string-append
                                   #$(file-append intel-media-driver "/lib/dri")
                                   ":" #$(file-append mesa "/lib/dri"))))
                  '())

           #$%usb-bus

           (define usb-arguments
             (let* ((devices '#$(usb-device-ids compartment))
                    (buses   (map (lambda (device)
                                    (apply usb-bus device))
                                  devices)))
               (append (if (member "xhci" buses)
                           '("-device" "qemu-xhci,id=xhci")
                           '())
                       (if (member "ehci" buses)
                           '("-device" "usb-ehci,id=ehci")
                           '())
                       (append-map (lambda (device bus index)
                                     (list "-device"
                                           (string-append
                                            "usb-host,bus=" bus
                                            ".0,id=usb" (number->string index)
                                            ",vendorid=0x" (first device)
                                            ",productid=0x" (second device))))
                                   devices buses
                                   (iota (length devices))))))

           (apply execl qemu qemu
                  "-enable-kvm" "-cpu" "host"
                  "-smp" #$(number->string (compartment-cpus compartment))
                  "-m" #$memory
                  "-object" #$(string-append "memory-backend-memfd,id=mem,size="
                                             memory ",share=on")
                  "-numa" "node,memdev=mem"
                  "-chardev" (string-append "socket,id=store,path=" socket)
                  "-device" "vhost-user-fs-pci,chardev=store,tag=store"
                  "-display" display-backend
                  "-monitor" "none" "-serial" "stdio"
                  "-qmp" (string-append "unix:" run "/qmp.sock,server=on,wait=off")
                  "-no-reboot"
                  "-kernel" #$(operating-system-kernel-file os)
                  "-initrd" #$(file-append os "/initrd")
                  "-append"
                  (string-join
                   (list (string-append "gnu.system=" #$os)
                         (string-append "gnu.load=" #$os "/boot")
                         #$@(if database
                                (list #~(string-append
                                         #$%store-database-argument
                                         #$database))
                                '())
                         #$@(operating-system-user-kernel-arguments os)))
                  (append
                   #$(if cid
                         #~(list "-device"
                                 #$(string-append "vhost-vsock-pci,guest-cid="
                                                  (number->string cid)))
                         #~'())
                   '#$(network-device-arguments compartment compartments)
                   (if state-size
                       (list "-drive" (string-append "file=" image
                                                     ",format=raw,if=virtio"))
                       '())
                   '#$(graphics-arguments compartment)
                   #$@(if token?
                          (list #~(list "-fw_cfg"
                                        (string-append
                                         #$(string-append
                                            "name=" %token-name ",file=")
                                         run "/token")))
                          '())
                   sound-arguments
                   usb-arguments
                   tap-arguments)))))))
