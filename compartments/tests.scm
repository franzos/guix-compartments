;; Run a system test with:
;;
;;   guix build -L . -e '(lambda () ((@ (gnu tests) system-test-value)
;;                                   (@ (compartments tests) %test-compartments)))'
;;
;; %test-compartments covers the host service, networking and storage;
;; %test-writable-store covers a guest that builds into its own store;
;; %test-software-graphics covers a screen the guest renders on its CPU;
;; %test-lifecycle covers starting, stopping, idle stop, the guest end of a
;; window session, and copying files in and out.  Each boots a host
;; in a VM, which boots the compartments, so they need nested KVM.

(define-module (compartments tests)
  #:use-module (compartments guest)
  #:use-module (compartments services)
  #:use-module (compartments vm)
  #:use-module ((gnu packages base) #:select (tar))
  #:use-module ((gnu packages compression) #:select (gzip))
  #:use-module (gnu packages glib)
  #:use-module ((gnu packages gnupg) #:select (guile-gcrypt))
  #:use-module ((gnu packages window-management) #:select (sway))
  #:use-module (gnu packages networking)
  #:use-module (gnu services)
  #:use-module (gnu services base)
  #:use-module (gnu services dns)
  #:use-module ((gnu services linux) #:select (kernel-module-loader-service-type))
  #:use-module (gnu services shepherd)
  #:use-module (gnu services vpn)
  #:use-module (gnu system)
  #:use-module (gnu system shadow)
  #:use-module (gnu system vm)
  #:use-module (gnu tests)
  #:use-module (guix gexp)
  #:export (test-compartments
            %test-compartments
            %test-software-graphics
            %test-writable-store
            %test-lifecycle))

(define %guest-build
  ;; Build something in the guest's store without the network: a derivation
  ;; whose builder and inputs the guest already has.
  (scheme-file
   "guest-build.scm"
   #~(begin
       (use-modules (guix derivations)
                    (guix store)
                    (ice-9 rdelim))
       (with-store store
         (let* ((sh   (canonicalize-path "/run/current-system/profile/bin/sh"))
                (item (string-append
                       "/gnu/store/"
                       (car (string-split (string-drop sh 11) #\/))))
                (drv  (derivation store "built-by-guest" sh
                                  '("-c" "echo built > $out")
                                  #:sources (requisites store (list item)))))
           (build-derivations store (list drv))
           (format #t "guest-build=~a~%"
                   (call-with-input-file (derivation->output-path drv)
                     read-line)))))))

(define (probe outside other sibling)
  "Return a program that prints what its compartment sees and reaches.
OUTSIDE and OTHER are HOST/PORT file names as bash's /dev/tcp understands
them.  It also sends its host name to OTHER's host on UDP port 9999, which
shows whether a packet got out even when no answer can come back."
  (program-file
   "probe"
   #~(begin
       (setenv "PATH" "/run/current-system/profile/bin:\
/run/current-system/profile/sbin")
       (system (string-append "echo guest=$(hostname) \
store-owner=$(stat -c %U /gnu/store) store-items=$(ls /gnu/store | wc -l) \
usb=$(cd /sys/bus/usb/devices 2>/dev/null \
      && grep -s . *-*/idVendor *-*/devnum | sort | tr '\\n' ,) \
drm=$(ls /sys/class/drm 2>/dev/null | tr '\\n' ,) \
boot=$(cat /proc/sys/kernel/random/boot_id) \
sound=$(tr -d ' \\n' < /proc/asound/pcm 2>/dev/null) \
boots=$(wc -l < /home/boots) \
address=$(ip -4 -br addr show eth0 | tr -s ' ' | cut -d' ' -f3)
for m in / /gnu/store /home; do findmnt -no TARGET,FSTYPE,OPTIONS $m; done
touch /gnu/store/x 2>&1
timeout 5 bash -c 'exec 3<>/dev/tcp/" #$outside "' 2>/dev/null \
  && echo outside=reachable || echo outside=UNREACHABLE
timeout 5 bash -c 'exec 3<>/dev/tcp/" #$other "' 2>/dev/null \
  && echo other=reachable || echo other=blocked
bash -c 'hostname > /dev/udp/" #$(car (string-split other #\/)) "/9999' 2>&1 \
  && echo datagram=sent || echo datagram=FAILED
ping -c 1 -W 2 " #$sibling " >/dev/null 2>&1 \
  && echo sibling=REACHABLE || echo sibling=blocked
if command -v guix >/dev/null; then
  guix repl " #$%guest-build " 2>/dev/null || echo guest-build=FAILED
fi")))))

(define (probe-service outside other sibling)
  (simple-service
   'probe shepherd-root-service-type
   (list (shepherd-service
          (provision '(probe))
          (requirement '(user-processes file-systems))
          (start #~(lambda _
                     (system "mkdir -p /home; date >> /home/boots")
                     ((make-forkexec-constructor
                       (list #$(file-append socat "/bin/socat")
                             ;; Let a probe finish after the peer closed its
                             ;; end.
                             "-t" "30"
                             "VSOCK-LISTEN:1234,reuseaddr,fork"
                             (string-append "EXEC:"
                                            #$(probe outside other sibling)))))))
          (stop #~(make-kill-destructor))))))

;; Throwaway WireGuard keys, for this test only.
(define %server-private-key "QAO0FWZFanJt4/8PP2XbbL6DVhql53H0hbf2H2k2Vns=")
(define %server-public-key "o39S09zBs9cOsC2mFEXGkxXWLRSJAFNDA/qz9VP/I2Y=")
(define %client-private-key "KJM4wNXXLV1i+hPEjIHdj77yDJNfpDwLAD6wtT/4138=")
(define %client-public-key "rcu2nV+h8NPP3SUHs3WeI+PKSsuCgUBSmOQ6JxD+2mQ=")

(define (install-key file key)
  "Return a gexp that writes KEY to FILE, readable by root only."
  #~(begin
      (unless (file-exists? (dirname #$file))
        (mkdir (dirname #$file)))
      (call-with-output-file #$file
        (lambda (port)
          (display #$key port)))
      (chmod #$file #o400)))

(define %vpn
  ;; A WireGuard gateway: what it routes for leaves through the tunnel or not
  ;; at all.  Its key lives on the state volume.  Vsock port 1235 takes the
  ;; tunnel down, to test that nothing leaks then.
  (compartment
    (name "vpn")
    (memory 512)
    (vsock-cid 5)
    (upstream "net")
    (tunnel (tunnel
             (interface "wg0")
             (name-server "10.8.0.1")))
    (operating-system
      (operating-system
        (inherit %base-guest)
        (host-name "vpn")
        (services
         (cons* (service wireguard-service-type
                         (wireguard-configuration
                          (addresses '("10.8.0.2/32"))
                          (private-key "/home/wireguard/private.key")
                          (bootstrap-private-key? #f)
                          (shepherd-requirement '(tunnel-key))
                          (peers
                           (list (wireguard-peer
                                  (name "outside")
                                  (endpoint "10.0.2.2:51820")
                                  (public-key %server-public-key)
                                  (allowed-ips '("0.0.0.0/0"))
                                  (keep-alive 5))))))
                (simple-service
                 'test shepherd-root-service-type
                 (list (shepherd-service
                        (provision '(tunnel-key))
                        (requirement '(file-systems))
                        (one-shot? #t)
                        (start #~(lambda _
                                   #$(install-key "/home/wireguard/private.key"
                                                  %client-private-key)
                                   #t)))
                       (shepherd-service
                        (provision '(tunnel-down))
                        (requirement '(user-processes))
                        (start #~(make-forkexec-constructor
                                  (list #$(file-append socat "/bin/socat")
                                        "VSOCK-LISTEN:1235,reuseaddr,fork"
                                        "SYSTEM:/run/current-system/profile\
/bin/herd stop wireguard-wg0 2>&1")))
                        (stop #~(make-kill-destructor)))))
                %base-services))))))

(define* (test-compartments #:optional (outside "outside.test/8080")
                            (other "outside.test/8081")
                            (tunnel "tunnel.test/8080")
                            (direct "10.0.2.2/8081"))
  "Return a network chain to test with: two application compartments behind a
firewall compartment, behind a net compartment that reaches the outside
through QEMU's user-mode network.  daily and work answer on vsock port 1234
(CIDs 3 and 4) with what they can reach, OUTSIDE and OTHER being the
HOST/PORT pairs they try.  work's firewall rules let it resolve names and
connect to port 8080 only, and it owns a USB device and a sound card that
only plays; daily's records too.  private (CID 6) sits behind the vpn
compartment, is disposable, and tries TUNNEL, which only the tunnel leads to,
and DIRECT, which the vpn compartment could reach without it."
  (define (router name upstream)
    (compartment
      (name name)
      (memory 512)
      (upstream upstream)
      (operating-system
        (operating-system
          (inherit %base-guest)
          (host-name name)))))

  (define* (application name cid sibling rules
                        #:key (upstream "firewall") (usb-devices '())
                        (state-size "1G") sound? microphone?
                        (first outside) (second other))
    (compartment
      (name name)
      (vsock-cid cid)
      (upstream upstream)
      (firewall-rules rules)
      (usb-devices usb-devices)
      (state-size state-size)
      (sound? sound?)
      (microphone? microphone?)
      (operating-system
        (operating-system
          (inherit %base-guest)
          (host-name name)
          (services (cons (probe-service first second sibling)
                          %base-services))))))

  ;; Addresses follow the position in this list: daily is 10.137.3.2 and work
  ;; is 10.137.4.2.
  (list (router "net" 'host)
        (router "firewall" "net")
        (application "daily" 3 "10.137.4.2" #f
                     #:sound? #t #:microphone? #t)
        (application "work" 4 "10.137.3.2"
                     '("udp dport 53 accept"
                       "tcp dport 8080 accept")
                     ;; The tablet the test gives its host.
                     #:usb-devices '("0627:0001") #:sound? #t)
        %vpn
        (application "private" 6 "10.137.3.2" #f #:state-size #f
                     #:upstream "vpn" #:first tunnel #:second direct)))

(define %host
  ;; The build environment has no network, so the host is the outside: QEMU's
  ;; user-mode network maps 10.0.2.2 to its loopback interface and sends DNS
  ;; queries to its resolver.
  (operating-system
    (inherit %base-guest)
    (host-name "host")
    (packages (cons socat %base-packages))
    (services
     (cons* (service compartments-service-type
                     (compartments-configuration
                       (compartments (test-compartments))))
            (service dnsmasq-service-type
                     (dnsmasq-configuration
                      (shepherd-requirement '(loopback))
                      (no-resolv? #t)
                      (addresses '("/outside.test/10.0.2.2"
                                   "/tunnel.test/10.8.0.1"))))
            ;; The other end of the vpn compartment's tunnel.
            (service wireguard-service-type
                     (wireguard-configuration
                      (addresses '("10.8.0.1/24"))
                      (port 51820)
                      (private-key "/etc/wireguard/private.key")
                      (bootstrap-private-key? #f)
                      (peers
                       (list (wireguard-peer
                              (name "vpn")
                              (public-key %client-public-key)
                              (allowed-ips '("10.8.0.2/32")))))))
            (simple-service 'server-key activation-service-type
                            (install-key "/etc/wireguard/private.key"
                                         %server-private-key))
            ;; Record the datagrams that probes send.
            (simple-service
             'datagrams shepherd-root-service-type
             (list (shepherd-service
                    (provision '(datagrams))
                    (requirement '(loopback))
                    (start #~(make-forkexec-constructor
                              (list #$(file-append socat "/bin/socat") "-u"
                                    "UDP-RECV:9999,reuseaddr"
                                    "OPEN:/var/log/datagrams,creat,append")))
                    (stop #~(make-kill-destructor)))))
            ;; WireGuard waits for it; the host needs no network of its own.
            (simple-service
             'networking shepherd-root-service-type
             (list (shepherd-service
                    (provision '(networking))
                    (requirement '(loopback))
                    (one-shot? #t)
                    (start #~(const #t)))))
            (simple-service 'resolver etc-service-type
                            `(("resolv.conf"
                               ,(plain-file "resolv.conf"
                                            "nameserver 127.0.0.1\n"))))
            (simple-service
             'outside shepherd-root-service-type
             (map (lambda (port)
                    (shepherd-service
                     (provision (list (symbol-append 'outside-
                                                     (string->symbol port))))
                     (requirement '(loopback))
                     (start #~(make-forkexec-constructor
                               (list #$(file-append socat "/bin/socat")
                                     #$(string-append
                                        "TCP-LISTEN:" port ",reuseaddr,fork")
                                     "SYSTEM:echo outside")))
                     (stop #~(make-kill-destructor))))
                  '("8080" "8081")))
            %base-services))))

(define %namespaces
  ;; Print which network namespace each QEMU process is in.
  "links=$(ip netns exec compartments readlink /proc/self/ns/net)
host=$(readlink /proc/1/ns/net)
for p in $(pgrep qemu); do
  name=$(tr '\\0' ' ' < /proc/$p/cmdline \\
         | grep -ao 'compartments/[a-z]*/store' | cut -d/ -f2)
  ns=$(readlink /proc/$p/ns/net)
  if [ \"$ns\" = \"$links\" ]; then echo $name=links
  elif [ \"$ns\" = \"$host\" ]; then echo $name=host
  else echo $name=other; fi
done | sort | tr '\\n' ' '")

(define* (test-helpers vm #:optional (arguments '()))
  "Return the definitions a test of VM starts with, as a list of gexps: the
marionette, 'shell' to run a command on the host, 'ask' and 'await' to query
a compartment's probe, and 'field' to pick a value from its answer.
ARGUMENTS are passed to the host's QEMU."
  (list
   #~(define marionette
       ;; The compartments need the host's virtualization extensions.
       (make-marionette (list #$vm "-cpu" "host" #$@arguments)))

   #~(define (shell command)
       ;; Run COMMAND on the host and return its output.
       (marionette-eval
        `(begin
           (use-modules (ice-9 popen) (ice-9 rdelim))
           (setenv "PATH" "/run/current-system/profile/bin:\
/run/current-system/profile/sbin")
           (let* ((pipe   (open-input-pipe ,command))
                  (output (read-string pipe)))
             (close-pipe pipe)
             output))
        marionette))

   #~(define (ask cid)
       (shell (format #f "socat -t40 -T40 - VSOCK-CONNECT:~a:1234 \
</dev/null 2>/dev/null" cid)))

   #~(define (await cid good?)
       ;; Ask the compartment at CID until its answer satisfies GOOD?.
       (let loop ((attempts 40))
         (let ((answer (ask cid)))
           (cond ((good? answer) answer)
                 ((zero? attempts) #f)
                 (else (sleep 2) (loop (- attempts 1)))))))

   #~(define (field name answer)
       ;; Return the value of NAME=VALUE in ANSWER.
       (let ((start (+ (string-contains answer (string-append name "="))
                       (string-length name) 1)))
         (substring answer start
                    (string-index answer char-set:whitespace start))))))

(define (run-compartments-test)
  (define os
    (marionette-operating-system %host))

  (define vm
    (virtual-machine
     (operating-system os)
     (memory-size 8192)
     (cpu-count 4)))

  (define test
    (with-imported-modules '((gnu build marionette))
      #~(begin
          (use-modules (gnu build marionette)
                       (srfi srfi-64))

          ;; A USB device for a compartment to take over.
          #$@(test-helpers vm '("-device" "qemu-xhci" "-device" "usb-tablet"))

          (define (isolated? answer)
            (and (string-contains answer "outside=reachable")
                 (string-contains answer "sibling=blocked")))

          (test-runner-current (system-test-runner #$output))
          (test-begin "compartments")

          (test-assert "daily reaches its upstream and nothing else"
            (await 3 isolated?))

          (test-assert "work reaches its upstream and nothing else"
            (await 4 isolated?))

          (test-assert "without firewall rules, any port is reachable"
            (string-contains (ask 3) "other=reachable"))

          (test-assert "firewall rules drop what they do not accept"
            (string-contains (ask 4) "other=blocked"))

          (test-assert "store is read-only and keeps its ownership"
            (let ((answer (ask 4)))
              (and (string-contains answer "store-owner=root")
                   (string-contains answer "/gnu/store virtiofs ro")
                   (string-contains answer "Read-only file system"))))

          (test-assert "store holds the guest's closure only"
            (let ((guest (string->number (field "store-items" (ask 4))))
                  (host  (string->number
                          (string-trim-both
                           (shell "ls /gnu/store | wc -l")))))
              (and (> guest 100) (< guest host))))

          (test-equal "store views stay out of the host's mount table"
            "0\n"
            (shell "grep -c 'compartments/[a-z]*[.]store' /proc/1/mountinfo"))

          (test-equal "the VMM user can't replace a state volume"
            "710 root\ncompartments\n"
            (shell "cd /var/lib/compartments/daily && \
stat -c '%a %U' . && stat -c %U state.img"))

          (test-assert "behind the vpn compartment, the tunnel is the way out"
            (await 6 (lambda (answer)
                       (string-contains answer "outside=reachable"))))

          (test-assert "datagrams from a compartment with a direct path arrive"
            (string-contains (shell "cat /var/log/datagrams") "daily"))

          (test-assert "without the tunnel, nothing leaves"
            (begin
              (shell "socat -t20 - VSOCK-CONNECT:5:1235 </dev/null")
              (let ((answer (ask 6)))
                (and (string-contains answer "outside=UNREACHABLE")
                     (string-contains answer "other=blocked")
                     (not (string-contains (shell "cat /var/log/datagrams")
                                           "private"))))))

          (test-assert "a USB device goes to the compartment that names it"
            (and (string-contains (field "usb" (ask 4)) "0627")
                 (not (string-contains (ask 3) "0627"))))

          (test-equal "the resume hook plugs it in again"
            '("" #t)
            (let* ((before (field "usb" (ask 4)))
                   (output (shell (string-append #$%resume-hook
                                                 " post suspend 2>&1"))))
              (list output
                    (->bool
                     (await 4 (lambda (answer)
                                (and (string-contains answer "0627")
                                     (not (string=? (field "usb" answer)
                                                    before)))))))))

          (test-assert "a sound card records only with a microphone"
            (let ((with    (field "sound" (ask 3)))
                  (without (field "sound" (ask 4))))
              (and (string-contains with "playback")
                   (string-contains with "capture")
                   (string-contains without "playback")
                   (not (string-contains without "capture")))))

          (test-assert "a compartment without a sound card has none"
            (string-null? (field "sound" (ask 6))))

          (test-assert "a disposable compartment keeps nothing"
            (let ((before (ask 6)))
              (shell "herd restart private 2>&1")
              (let ((after (await 6 (lambda (answer)
                                      (and (string-contains answer "boot=")
                                           (not (string=?
                                                 (field "boot" answer)
                                                 (field "boot" before))))))))
                (and after
                     (not (string-contains after "/home ext4"))
                     (string=? "1" (field "boots" after))))))

          (test-assert "root is ephemeral, state is a volume"
            (let ((answer (ask 3)))
              (and (string-contains answer "/ tmpfs")
                   (string-contains answer "/home ext4"))))

          (test-equal "every QEMU runs as the compartments user"
            "6 0\n"
            (shell "echo $(pgrep -c qemu) $(pgrep -c -u root qemu)"))

          (test-equal "only net stays in the host's network namespace"
            "daily=links firewall=links net=host private=links vpn=links \
work=links "
            (shell #$%namespaces))

          (test-equal "links namespace has no addresses"
            "0\n"
            (shell "ip netns exec compartments ip -o addr | wc -l"))

          (test-equal "host namespace has no link devices"
            "0\n"
            (shell "ip -o link | grep -c ': c[0-9]'"))

          (test-assert "stop shuts the guest down"
            (let ((seconds (string->number
                            (string-trim-both
                             (shell "start=$(date +%s)
herd stop daily >/dev/null 2>&1; echo $(( $(date +%s) - start ))")))))
              (and (< seconds 20)
                   (string=? "5\n" (shell "pgrep -c qemu")))))

          (test-assert "state survives a restart"
            (begin
              (shell "herd start daily 2>&1")
              (await 3 (lambda (answer)
                         (and (string-contains answer "boots=2")
                              (isolated? answer))))))

          (test-assert "routing survives a firewall restart"
            (begin
              (shell "herd restart firewall 2>&1")
              (await 3 isolated?)))

          (test-end))))

  (gexp->derivation "compartments-test" test))

(define %test-compartments
  (system-test
   (name "compartments")
   (description "Run a chain of compartments under the host service and check
their isolation, storage and life cycle.")
   (value (run-compartments-test))))

(define %builder
  ;; A compartment that may add to its store; it has no network.
  (compartment
    (name "builder")
    (vsock-cid 3)
    (writable-store? #t)
    (operating-system
      (operating-system
        (inherit %base-guest)
        (host-name "builder")
        (services (cons (probe-service "none.test/1" "none.test/1" "127.0.0.2")
                        %base-services))))))

(define (run-writable-store-test)
  (define os
    (marionette-operating-system
     (operating-system
       (inherit %base-guest)
       (host-name "host")
       (packages (cons socat %base-packages))
       (services (cons (service compartments-service-type
                                (compartments-configuration
                                  (compartments (list %builder))))
                       %base-services)))))

  (define vm
    (virtual-machine
     (operating-system os)
     (memory-size 4096)
     (cpu-count 4)))

  (define test
    (with-imported-modules '((gnu build marionette))
      #~(begin
          (use-modules (gnu build marionette)
                       (srfi srfi-64))

          #$@(test-helpers vm)

          (define (built? answer)
            (string-contains answer "guest-build=built"))

          (define items 0)

          (test-runner-current (system-test-runner #$output))
          (test-begin "writable-store")

          ;; A probe counts the store's items before it builds, so the first
          ;; answer has the count of a store the guest has not added to.
          (test-assert "the guest builds into its store"
            (let ((answer (await 3 built?)))
              (set! items (string->number (field "store-items" answer)))
              answer))

          (test-assert "what it built survives a restart"
            (begin
              (shell "herd restart builder 2>&1")
              (let ((answer (await 3 (lambda (answer)
                                       (string-contains answer "boots=2")))))
                (and answer
                     (built? answer)
                     (< items
                        (string->number (field "store-items" answer)))))))

          (test-assert "the host's store is untouched"
            (string=? "0\n"
                      (shell "ls /gnu/store | grep -c built-by-guest")))

          (test-end))))

  (gexp->derivation "writable-store-test" test))

(define %test-writable-store
  (system-test
   (name "writable-store")
   (description "Run a compartment with a writable store and check that it
can build, and that what it builds persists in the guest only.")
   (value (run-writable-store-test))))

(define %console-taken
  ;; Turn the console's keyboard off, as a compositor does.
  (simple-service
   'console-taken shepherd-root-service-type
   (list (shepherd-service
          (provision '(console-taken))
          (requirement '(term-tty1))
          (one-shot? #t)
          (modules '((system foreign)))
          (start #~(lambda _
                     (let ((ioctl (pointer->procedure
                                   int (dynamic-func "ioctl" (dynamic-link))
                                   (list int unsigned-long int))))
                       (call-with-output-file "/dev/tty1"
                         (lambda (port)
                           ;; KDSKBMODE, K_OFF
                           (zero? (ioctl (fileno port) #x4b45 4)))))))))))

(define (run-software-graphics-test)
  (define os
    (marionette-operating-system
     (operating-system
       (inherit %base-guest)
       (host-name "host")
       (packages (cons socat %base-packages))
       (services
        (cons (service compartments-service-type
                       (compartments-configuration
                         (compartments
                          (list (compartment
                                  (name "screen")
                                  (vsock-cid 3)
                                  (graphics 'software)
                                  (operating-system
                                    (operating-system
                                      (inherit %base-guest)
                                      (host-name "screen")
                                      (services
                                       (cons* (probe-service "none.test/1"
                                                             "none.test/1"
                                                             "127.0.0.2")
                                              %console-taken
                                              %base-services)))))))))
              %base-services)))))

  (define vm
    (virtual-machine
     (operating-system os)
     (memory-size 4096)
     (cpu-count 4)))

  (define test
    (with-imported-modules '((gnu build marionette))
      #~(begin
          (use-modules (gnu build marionette)
                       (srfi srfi-64))

          #$@(test-helpers vm)

          (test-runner-current (system-test-runner #$output))
          (test-begin "software-graphics")

          (test-assert "the guest has a display device"
            (let ((answer (await 3 (lambda (answer)
                                     (string-contains answer "card0")))))
              (and answer
                   (member "card0"
                           (string-split (field "drm" answer) #\,)))))

          (test-assert "the screen goes on a bus"
            (string-contains (shell "pgrep -a qemu") "-display dbus,gl=off"))

          (test-assert "stop shuts the guest down although its console is taken"
            (let ((seconds (string->number
                            (string-trim-both
                             (shell "start=$(date +%s)
herd stop screen >/dev/null 2>&1; echo $(( $(date +%s) - start ))")))))
              (and (< seconds 20)
                   (string=? "0\n" (shell "pgrep -c qemu")))))

          (test-end))))

  (gexp->derivation "software-graphics-test" test))

(define %test-software-graphics
  (system-test
   (name "software-graphics")
   (description "Run a compartment with a screen the guest renders on its CPU
and check that the guest has a display device and its screen goes on a bus.")
   (value (run-software-graphics-test))))

(define %holder
  ;; A client that stays on the display bus as a viewer would, until killed.
  "until gdbus wait --address \
unix:path=/run/compartments/screen/display-bus.sock --timeout 600 \
org.example.Never; do sleep 1; done")

(define %rogue-archives
  ;; What a compromised guest might send instead of its outbox: 0.tar holds a
  ;; name that climbs out, 1.tar an absolute name, 2.tar a symbolic link,
  ;; 3.tar is compressed, 4.tar holds a hard link, 5.tar a named pipe, and
  ;; 6.tar the names f, keep.txt and new.txt.
  (computed-file
   "rogue-archives"
   (with-imported-modules '((guix build utils))
     #~(begin
         (use-modules (guix build utils))
         (define tar #$(file-append tar "/bin/tar"))
         (define (archive n . arguments)
           (apply invoke tar "-cf"
                  (string-append #$output "/" (number->string n) ".tar")
                  arguments))
         (define (write-file file text)
           (call-with-output-file file
             (lambda (port)
               (display text port))))
         (mkdir-p #$output)
         (mkdir "e")
         (write-file "e/f" "rogue")
         (symlink "/etc" "e/link")
         (link "e/f" "e/h")
         (mknod "e/p" 'fifo #o644 0)
         (with-directory-excursion "e"
           (archive 0 "--absolute-names" "../e/f"))
         (archive 1 "--absolute-names" "--transform=s,^e/f$,/tmp/absolute,"
                  "e/f")
         (archive 2 "e/link")
         (archive 3 (string-append "--use-compress-program="
                                   #$(file-append gzip "/bin/gzip"))
                  "e/f")
         (archive 4 "e/f" "e/h")
         (archive 5 "e/p")
         (mkdir "six")
         (for-each (lambda (name)
                     (write-file (string-append "six/" name) "rogue"))
                   '("f" "keep.txt" "new.txt"))
         (archive 6 "-C" "six" "f" "keep.txt" "new.txt")))))

(define %rogue-agent
  ;; Proves it knows its compartment's token, as a compromised guest can, and
  ;; answers each request with the next of %rogue-archives.
  (list
   (simple-service 'firmware-configuration kernel-module-loader-service-type
                   '("qemu_fw_cfg"))
   (simple-service
    'rogue-agent shepherd-root-service-type
    (list (shepherd-service
           (provision '(rogue-agent))
           (requirement '(user-processes kernel-module-loader))
           (start #~(make-forkexec-constructor
                     (list #$(program-file
                              "rogue-agent"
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
                                      (call-with-input-file
                                          #$(string-append
                                             "/sys/firmware/qemu_fw_cfg/\
by_name/" %token-name "/raw")
                                        get-string-all))
                                    (define listener
                                      (vsock-listen #$%transfers-port))
                                    (let loop ((n 0))
                                      (let ((port (next-host
                                                   listener
                                                   (lambda (port)
                                                     (guest-check port token
                                                                  "transfers"
                                                                  2))
                                                   #f)))
                                        (read-text port 4 2)
                                        (put-bytevector
                                         port
                                         (call-with-input-file
                                             (string-append
                                              #$%rogue-archives "/"
                                              (number->string n) ".tar")
                                           get-bytevector-all
                                           #:binary #t))
                                        (close-port port)
                                        (loop (+ n 1))))))))))
           (stop #~(make-kill-destructor)))))))

(define %dial-guest
  ;; Run as "dial-guest [--insist] CID PORT TOKEN-FILE [REQUEST [FILE]]":
  ;; the host's side of the handshake with the token in TOKEN-FILE, then
  ;; REQUEST and FILE; print what the guest sends, or "refused" if it can't
  ;; prove it knows the token.  With --insist, carry on with a wrong proof
  ;; anyway.  Without REQUEST, print the first byte the guest sends.
  (program-file
   "dial-guest"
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

         (define (dial insist? cid port token-file request)
           (let* ((token      (call-with-input-file token-file
                                get-string-all))
                  (connection (vsock-connect cid port))
                  (mine       (host-hello connection)))
             (if (or (eq? #t (host-check connection token
                                         (if (= port #$%window-port)
                                             "window"
                                             "transfers")
                                         mine 5))
                     (and insist?
                          (begin
                            (put-string connection (make-string 64 #\0))
                            #t)))
                 (match request
                   (()
                    (when (readable? connection 10)
                      (let ((byte (get-u8 connection)))
                        (unless (eof-object? byte)
                          (put-u8 (current-output-port) byte)))))
                   ((request . file)
                    (put-string connection (string-append request "\n"))
                    (match file
                      (() #t)
                      ((file)
                       (put-bytevector connection
                                       (call-with-input-file file
                                         get-bytevector-all
                                         #:binary #t))))
                    (shutdown connection 1)
                    (let ((bytes (get-bytevector-all connection)))
                      (unless (eof-object? bytes)
                        (put-bytevector (current-output-port) bytes)))))
                 (display "refused"))))

         (match (command-line)
           ((_ "--insist" cid port token-file . request)
            (dial #t (string->number cid) (string->number port) token-file
                  request))
           ((_ cid port token-file . request)
            (dial #f (string->number cid) (string->number port) token-file
                  request)))))))

(define %wayland-session
  ;; A headless sway as user "app", started on demand: a connection to vsock
  ;; port 1235 starts it, and port 1236 answers with its logs.
  (list
   (simple-service
    'wayland-session shepherd-root-service-type
    (list (shepherd-service
           (provision '(wayland-session))
           (requirement '(user-processes user-homes))
           (auto-start? #f)
           (start #~(lambda _
                      (let* ((account (getpwnam "app"))
                             (runtime (string-append
                                       "/run/user/"
                                       (number->string (passwd:uid account)))))
                        (unless (file-exists? "/run/user")
                          (mkdir "/run/user" #o755))
                        (unless (file-exists? runtime)
                          (mkdir runtime #o700)
                          (chown runtime (passwd:uid account)
                                 (passwd:gid account)))
                        ((make-forkexec-constructor
                          (list #$(file-append sway "/bin/sway") "-c"
                                #$(plain-file "sway.conf" ""))
                          #:user "app" #:group "users"
                          #:log-file "/var/log/wayland-session.log"
                          #:environment-variables
                          (list (string-append "XDG_RUNTIME_DIR=" runtime)
                                (string-append "HOME=" (passwd:dir account))
                                "WLR_BACKENDS=headless"
                                "WLR_RENDERER=pixman"
                                "WLR_LIBINPUT_NO_DEVICES=1"))))))
           (stop #~(make-kill-destructor)))
          (shepherd-service
           (provision '(wayland-session-log))
           (requirement '(user-processes))
           (start #~(make-forkexec-constructor
                     (list #$(file-append socat "/bin/socat")
                           "VSOCK-LISTEN:1236,reuseaddr,fork"
                           "SYSTEM:cat /var/log/wayland-session.log \
/var/log/transfers.log; ls -la /run/user/*")))
           (stop #~(make-kill-destructor)))
          (shepherd-service
           (provision '(wayland-session-trigger))
           (requirement '(user-processes))
           (start #~(make-forkexec-constructor
                     (list #$(file-append socat "/bin/socat")
                           "VSOCK-LISTEN:1235,reuseaddr,fork"
                           "EXEC:/run/current-system/profile/bin/herd start \
wayland-session")))
           (stop #~(make-kill-destructor)))))))

(define %listing-cap-check
  ;; Lists an archive of 12 entries with the entry cap lowered to 10.
  (program-file
   "listing-cap-check"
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
         #$%handshake
         #$%transfers
         (let ((directory (string-append (getcwd) "/entries")))
           (mkdir directory)
           (for-each (lambda (n)
                       (call-with-output-file
                           (string-append directory "/" (number->string n))
                         (const #t)))
                     (iota 11))
           (system* #$(file-append tar "/bin/tar") "-cf" "entries.tar"
                    "entries")
           (set! %entry-limit 10)
           (display (listing-problem (open-file "entries.tar" "r"))))))))

(define %inbox-listing
  ;; Answers on vsock port 1234 with what the app user's inbox holds.
  (simple-service
   'inbox-listing shepherd-root-service-type
   (list (shepherd-service
          (provision '(inbox-listing))
          (requirement '(user-processes))
          (start #~(make-forkexec-constructor
                    (list #$(file-append socat "/bin/socat")
                          "VSOCK-LISTEN:1234,reuseaddr,fork"
                          (string-append
                           "EXEC:"
                           #$(program-file
                              "inbox-listing"
                              #~(begin
                                  (use-modules (ice-9 ftw)
                                               (ice-9 textual-ports))
                                  (let ((inbox "/home/app/inbox"))
                                    (format #t "inbox=~{~a~^,~}~%"
                                            (scandir inbox
                                                     (lambda (file)
                                                       (not (member file
                                                                    '("." ".."))))))
                                    (format #t "owner=~a~%"
                                            (passwd:name
                                             (getpwuid
                                              (stat:uid
                                               (stat (string-append
                                                      inbox "/in.txt"))))))
                                    (format #t "text=~a~%"
                                            (call-with-input-file
                                                (string-append inbox "/in.txt")
                                              get-string-all)))))))))
          (stop #~(make-kill-destructor))))))

(define %outbox-file
  ;; A file for the host to copy out of the app user's outbox.
  (simple-service
   'outbox-file shepherd-root-service-type
   (list (shepherd-service
          (provision '(outbox-file))
          (requirement '(user-homes))
          (one-shot? #t)
          (start #~(lambda _
                     (let ((account (getpwnam "app"))
                           (outbox  "/home/app/outbox"))
                       (unless (file-exists? outbox)
                         (mkdir outbox))
                       (call-with-output-file (string-append outbox "/out.txt")
                         (lambda (port)
                           (display "from the guest" port)))
                       (for-each (lambda (file)
                                   (chown file (passwd:uid account)
                                          (passwd:gid account)))
                                 (list outbox
                                       (string-append outbox "/out.txt")))
                       #t)))))))

(define (run-lifecycle-test)
  (define (app-guest name . extra)
    ;; A guest with user "app" and the services EXTRA.
    (operating-system
      (inherit %base-guest)
      (host-name name)
      (users (cons (user-account
                     (name "app")
                     (group "users"))
                   %base-user-accounts))
      (services (append extra %base-services))))

  (define os
    (marionette-operating-system
     (operating-system
       (inherit %base-guest)
       (host-name "host")
       (users (cons* (user-account
                       (name "member")
                       (group "users")
                       (supplementary-groups (list %display-group)))
                     (user-account
                       (name "outsider")
                       (group "users"))
                     %base-user-accounts))
       (packages (cons* socat (list glib "bin") %base-packages))
       (services
        (cons* (service compartments-service-type
                        (compartments-configuration
                          (compartments
                           (list (compartment
                                   (name "screen")
                                   (vsock-cid 3)
                                   (graphics 'software)
                                   (transfers 'none)
                                   (auto-start? #f)
                                   (idle-stop 1)
                                   (operating-system
                                     (operating-system
                                       (inherit %base-guest)
                                       (host-name "screen")
                                       (services
                                        (cons (probe-service "none.test/1"
                                                             "none.test/1"
                                                             "127.0.0.2")
                                              %base-services)))))
                                 (compartment
                                   (name "windows")
                                   (vsock-cid 4)
                                   (level 'min)
                                   (graphics 'software)
                                   (display 'windows)
                                   (auto-start? #f)
                                   (operating-system
                                     (app-guest
                                      "windows"
                                      (service
                                       window-session-service-type
                                       ;; A Wayland client that waits for its
                                       ;; compositor to go.
                                       (window-session-configuration
                                         (user "app")
                                         (command
                                          (list (file-append socat
                                                             "/bin/socat")
                                                "-u"
                                                "UNIX-CONNECT:\
/run/user/1000/wayland-window"
                                                "/dev/null"))))
                                      (service transfers-service-type
                                               (transfers-configuration
                                                 (user "app")))
                                      %inbox-listing
                                      %outbox-file)))
                                 ;; A compromised guest, as far as transfers
                                 ;; go.
                                 (compartment
                                   (name "rogue")
                                   (vsock-cid 5)
                                   (graphics 'software)
                                   (auto-start? #f)
                                   (operating-system
                                     (operating-system
                                       (inherit %base-guest)
                                       (host-name "rogue")
                                       (services
                                        (append %rogue-agent
                                                %base-services)))))
                                 (compartment
                                   (name "desk")
                                   (vsock-cid 6)
                                   (graphics 'software)
                                   (auto-start? #f)
                                   (operating-system
                                     (apply app-guest "desk"
                                            (service transfers-service-type
                                                     (transfers-configuration
                                                       (user "app")))
                                            %wayland-session)))))))
               (extra-special-file "/usr/local/bin/dial-guest" %dial-guest)
               %base-services)))))

  (define vm
    (virtual-machine
     (operating-system os)
     (memory-size 4096)
     (cpu-count 4)))

  (define test
    (with-imported-modules '((gnu build marionette))
      #~(begin
          (use-modules (gnu build marionette)
                       (ice-9 popen)
                       (ice-9 rdelim)
                       (ice-9 regex)
                       (srfi srfi-1)
                       (srfi srfi-64))

          #$@(test-helpers vm)

          (define (as user command)
            ;; Run COMMAND as USER; return its output and exit status.
            (shell (format #f "su -l ~a -c '~a' 2>&1; echo status=$?"
                           user command)))

          (define (running?)
            (string-contains (shell "herd status screen") "It is running"))

          (define (dial . arguments)
            (shell (string-append "timeout 60 /usr/local/bin/dial-guest "
                                  (string-join arguments " ")
                                  " 2>/dev/null")))

          (test-runner-current (system-test-runner #$output))
          (test-begin "lifecycle")

          (test-equal "an archive over the entry cap is refused"
            "it has more than 10 entries"
            (let* ((pipe   (open-input-pipe #$%listing-cap-check))
                   (output (read-string pipe)))
              (close-pipe pipe)
              output))

          (test-assert "the control socket is up"
            (wait-for-unix-socket "/run/compartments-control/control.sock"
                                  marionette))

          (test-assert "a member starts the compartment"
            (string-contains (as "member" "compartment start screen")
                             "status=0"))

          (shell (string-append "su -l member -c '" #$%holder
                                "' </dev/null >/dev/null 2>&1 &"))

          (test-assert "the probe answers"
            (await 3 (lambda (answer)
                       (string-contains answer "guest=screen"))))

          (test-equal "without transfers, copying in is refused"
            "compartment: screen: no compartment with transfers by that \
name\nstatus=1\n"
            (as "member" "compartment copy-in screen /etc/hostname"))

          (test-equal "without transfers, there is no token and no agent"
            "token=no agent=no\n"
            (shell "test -e /run/compartments/screen/token \
&& echo -n token=yes || echo -n token=no; \
socat -T5 - VSOCK-CONNECT:3:4002 </dev/null >/dev/null 2>&1 \
&& echo ' agent=yes' || echo ' agent=no'"))

          (test-equal "status reports it"
            "running\nstatus=0\n"
            (as "member" "compartment status screen"))

          (test-equal "an unknown name is refused"
            "compartment: nosuch: unknown compartment\nstatus=1\n"
            (as "member" "compartment start nosuch"))

          (test-assert "a non-member is refused"
            (let ((output (as "outsider" "compartment start screen")))
              (and (string-contains output "permission denied")
                   (string-contains output "status=1"))))

          (test-assert "the desktop entry opens it"
            (string-match
             "Exec=/gnu/store/[^ ]+/bin/compartment open screen\n"
             (shell "cat /run/current-system/profile/share/applications/\
compartment-screen.desktop")))

          (test-assert "a viewer keeps it running past its idle time"
            (begin
              (sleep 150)
              (running?)))

          (test-assert "without a viewer it is stopped after its idle time"
            (let ((start (current-time)))
              (shell "pkill -f 'org[.]example[.]Never'")
              (let loop ()
                (cond ((not (running?))
                       (>= (- (current-time) start) 60))
                      ((> (- (current-time) start) 240) #f)
                      (else (sleep 5) (loop))))))

          (define (session-answer)
            ;; Dial the window session until it takes the connection for an
            ;; app's; return what it writes first, or #f.
            (let loop ((attempts 60))
              (let ((answer (dial "4 4001 /run/compartments/windows/token")))
                (cond ((string=? answer "c") answer)
                      ((zero? attempts) #f)
                      (else (sleep 2) (loop (- attempts 1)))))))

          (test-assert "a member starts a compartment with windows"
            (string-contains (as "member" "compartment start windows")
                             "status=0"))

          (test-equal "its window session gives the host an app's connection"
            "c"
            (session-answer))

          (shell "head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' \
> /tmp/wrong-token")

          (test-equal "a host without the token gets no connection"
            '("refused" "")
            (list (dial "4 4001 /tmp/wrong-token")
                  (dial "--insist 4 4001 /tmp/wrong-token")))

          (test-equal "a second session does too"
            "c"
            (session-answer))

          (test-equal "the token is for the display group only"
            "440 compartments compartments-display\n"
            (shell "stat -c '%a %U %G' /run/compartments/windows/token"))

          (test-assert "opening its windows needs a Wayland session"
            (let ((output (as "member" "compartment open windows")))
              (and (string-contains output "windows: its windows need a \
Wayland session")
                   (string-contains output "status=1"))))

          (define (await-agent cid)
            ;; Wait until the transfers agent of CID takes connections.
            (let loop ((attempts 60))
              (or (string=? "" (shell (format #f "socat -T2 - \
VSOCK-CONNECT:~a:4002 </dev/null >/dev/null 2>&1 || echo no" cid)))
                  (and (positive? attempts)
                       (begin
                         (sleep 2)
                         (loop (- attempts 1)))))))

          (define (inbox)
            (shell "socat -T10 - VSOCK-CONNECT:4:1234 </dev/null"))

          (test-assert "its transfers agent answers"
            (await-agent 4))

          (test-equal "a member copies a file in"
            "status=0\n"
            (as "member" "printf hello > in.txt && \
compartment copy-in windows in.txt"))

          (test-equal "it lands in the user's inbox"
            "inbox=in.txt\nowner=app\ntext=hello\n"
            (inbox))

          (test-equal "copying in leaves out links and refuses two files of \
the same name"
            '("compartment: left out link: not a directory or a regular \
file\ncompartment: windows: left out, its inbox has them already: \
in.txt\nstatus=0\n"
              "compartment: two of the files have the same name\nstatus=1\n")
            (list (as "member" "ln -sf /etc/passwd link && \
compartment copy-in windows link in.txt")
                  (as "member" "mkdir -p d && printf x > d/in.txt && \
compartment copy-in windows in.txt d/in.txt")))

          (test-equal "and doesn't replace what the inbox has"
            "inbox=in.txt\nowner=app\ntext=hello\n"
            (inbox))

          (test-equal "a member copies the outbox out"
            "/home/member/Downloads/windows\nstatus=0\n\
700 from the guest\n"
            (string-append
             (as "member" "compartment copy-out windows")
             (shell "echo $(stat -c %a /home/member/Downloads/windows) \
$(cat /home/member/Downloads/windows/out.txt)")))

          (test-assert "a non-member is refused"
            (let ((output (as "outsider" "printf x > x.txt && \
compartment copy-in windows x.txt")))
              (and (string-contains output "windows: cannot read its token: \
Permission denied")
                   (string-contains output "status=1"))))

          (test-equal "a guest that doesn't know the token gets nothing"
            "compartment: windows: what answers at its vsock-cid doesn't \
know its token\nstatus=1\n"
            (begin
              (shell "cp /run/compartments/windows/token /tmp/token; \
cat /tmp/wrong-token > /run/compartments/windows/token")
              (let ((output (as "member" "compartment copy-in windows in.txt")))
                (shell "cat /tmp/token > /run/compartments/windows/token")
                output)))

          (shell "mkdir -p /tmp/e && echo x > /tmp/e/f && ln -sf /etc /tmp/e/link
cd /tmp/e && tar --absolute-names -cf /tmp/climb.tar ../e/f
tar -C /tmp/e -cf /tmp/link.tar link
tar -C /tmp/e -cf /tmp/good.tar f
gzip -c /tmp/good.tar > /tmp/good.tar.gz")

          (test-equal "a host without the token can't copy in"
            '("refused" "")
            (list (dial "4 4002 /tmp/wrong-token in /tmp/good.tar")
                  (dial "--insist 4 4002 /tmp/wrong-token in /tmp/good.tar")))

          (test-equal "the guest refuses names outside the inbox, links and \
compressed streams"
            '("error unpacking failed\n"
              "error link: not a directory or a file with a single link\n"
              "error it is not an uncompressed tar archive\n")
            (map (lambda (archive)
                   (dial "4 4002 /run/compartments/windows/token in" archive))
                 '("/tmp/climb.tar" "/tmp/link.tar" "/tmp/good.tar.gz")))

          (test-equal "and keeps its inbox as it was"
            "inbox=in.txt\nowner=app\ntext=hello\n"
            (inbox))

          (test-equal "the clipboard of windows goes through them"
            "error the clipboard goes through its windows\n"
            (dial "4 4002 /run/compartments/windows/token clip-out"))

          (test-equal "a stopped compartment has no token, and copies are \
refused"
            '("token=no\n"
              "compartment: windows: it is not running\nstatus=1\n"
              "compartment: windows: it is not running\nstatus=1\n")
            (begin
              (as "member" "compartment stop windows")
              (list (shell "test -e /run/compartments/windows/token \
&& echo token=yes || echo token=no")
                    (as "member" "compartment copy-in windows in.txt")
                    (as "member" "compartment copy-out windows"))))

          (test-assert "a member starts a compromised compartment"
            (and (string-contains (as "member" "compartment start rogue")
                                  "status=0")
                 (await-agent 5)))

          (test-equal "the host refuses what it sends"
            '("compartment: rogue: refused what it sent: unpacking failed\n\
status=1\n"
              "/home/member/out\nstatus=0\n"
              "compartment: rogue: refused what it sent: e/link: not a \
directory or a file with a single link\nstatus=1\n"
              "compartment: rogue: refused what it sent: it is not an \
uncompressed tar archive\nstatus=1\n"
              "compartment: rogue: refused what it sent: e/f: not a \
directory or a file with a single link\nstatus=1\n"
              "compartment: rogue: refused what it sent: e/p: not a \
directory or a file with a single link\nstatus=1\n")
            (map (lambda (n)
                   (as "member" "compartment copy-out rogue /home/member/out"))
                 (iota 6)))

          (test-equal "an absolute name lands inside, and nothing else"
            "tmp\nabsolute=no\n"
            (shell "ls /home/member/out; test -e /tmp/absolute \
&& echo absolute=yes || echo absolute=no"))

          (test-equal "it replaces nothing and writes through no link"
            "existing\ncompartment: rogue: left out, existing has them \
already: f, keep.txt\nstatus=0\n\
mine /tmp/rogue-target rogue target=no\n"
            (begin
              (as "member" "mkdir existing && ln -s /tmp/rogue-target \
existing/f && printf mine > existing/keep.txt")
              (string-append
               (as "member" "compartment copy-out rogue existing")
               (shell "cd /home/member/existing; echo $(cat keep.txt) \
$(readlink f) $(cat new.txt) target=$(test -e /tmp/rogue-target && echo yes \
|| echo no)"))))

          (test-assert "a member starts a compartment with a desktop"
            (and (string-contains (as "member" "compartment stop rogue")
                                  "status=0")
                 (string-contains (as "member" "compartment start desk")
                                  "status=0")
                 (await-agent 6)))

          (test-equal "without a Wayland session, the clipboard says so"
            "compartment: desk: app has no Wayland session\nstatus=1\n"
            (as "member" "printf hi | compartment clipboard-in desk"))

          (test-equal "with one, text goes in and comes out"
            "from the host\nstatus=0\n"
            (begin
              (shell "socat -T5 - VSOCK-CONNECT:6:1235 </dev/null")
              (let loop ((attempts 30))
                (let ((output (as "member" "printf \"from the host\" \
| compartment clipboard-in desk && compartment clipboard-out desk && echo")))
                  (cond ((string-contains output "from the host") output)
                        ((zero? attempts)
                         (string-append
                          output
                          (shell "socat -T5 - VSOCK-CONNECT:6:1236 \
</dev/null")))
                        (else
                         (sleep 2)
                         (loop (- attempts 1))))))))

          (test-assert "text over 1 MiB is refused"
            (begin
              (shell "head -c 1100000 /dev/zero | tr \"\\000\" a > /tmp/big")
              (let ((host  (as "member" "compartment clipboard-in desk \
< /tmp/big"))
                    (guest (dial "6 4002 /run/compartments/desk/token \
clip-in /tmp/big")))
                (and (string-contains host "the text is over 1 MiB")
                     (string-contains host "status=1")
                     (string=? guest "error the text is over 1 MiB, or \
stalled\n")))))

          (test-assert "a non-member gets no clipboard"
            (let ((output (as "outsider" "compartment clipboard-out desk")))
              (and (string-contains output "desk: cannot read its token: \
Permission denied")
                   (string-contains output "status=1"))))

          (test-end))))

  (gexp->derivation "lifecycle-test" test))

(define %test-lifecycle
  (system-test
   (name "lifecycle")
   (description "Start and stop a compartment as an unprivileged member of
the display group, check that it is stopped once it has had no viewer for its
idle time, check the guest end of a window session, and copy files in and out
of a compartment, from a well-behaved guest and from a compromised one.")
   (value (run-lifecycle-test))))
