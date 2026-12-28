(define-module (compartments records)
  #:use-module (guix records)
  #:export (compartments-configuration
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
            tunnel-name-server))

(define-record-type* <compartments-configuration>
  compartments-configuration make-compartments-configuration
  compartments-configuration?
  (level        compartments-configuration-level        ;'min | 'med | 'max
                (default 'med))
  ;; 'desktop, or 'admin for a host with no network of its own.
  (role         compartments-configuration-role
                (default 'desktop))
  (compartments compartments-configuration-compartments ;list of <compartment>
                (default '())))

(define-record-type* <compartment>
  compartment make-compartment
  compartment?
  (name              compartment-name)              ;string
  (operating-system  compartment-operating-system)  ;<operating-system>
  (memory            compartment-memory             ;MiB
                     (default 1024))
  (cpus              compartment-cpus
                     (default 1))
  ;; As understood by truncate(1), or #f for a disposable compartment: no
  ;; state volume, nothing survives a restart.
  (state-size        compartment-state-size
                     (default "1G"))
  (state-mount-point compartment-state-mount-point
                     (default "/home"))
  (vsock-cid         compartment-vsock-cid          ;integer >= 3 | #f
                     (default #f))
  ;; #f for no network, 'host for NAT through the host's network stack, or
  ;; the name of the compartment that routes for this one.
  (upstream          compartment-upstream
                     (default #f))
  ;; #f to reach everything through the upstream, or a list of nftables
  ;; rules such as "tcp dport 443 accept"; what none of them accepts is
  ;; dropped, DNS included.  The upstream compartment enforces them.
  (firewall-rules    compartment-firewall-rules
                     (default #f))
  ;; #f, or a <tunnel> for a compartment that routes for others
  ;; through a tunnel its system sets up, such as WireGuard.
  (tunnel            compartment-tunnel
                     (default #f))
  ;; Whether the guest may add to its store, with "guix shell" for example.
  ;; What it adds lives on the state volume and is seen by no one else.
  (writable-store?   compartment-writable-store?
                     (default #f))
  ;; 'min, 'med or 'max, or #f to inherit the host's.
  (level             compartment-level
                     (default #f))
  ;; Option names whose level violations are accepted: graphics, video?,
  ;; usb-devices, display, transfers.
  (exceptions        compartment-exceptions
                     (default '()))
  ;; #f for a headless guest, #t for a screen whose kind the level decides,
  ;; 'software for a screen the guest renders on its CPU, the host receiving
  ;; pixels, or 'accelerated for a screen rendered with the host's GPU.  It
  ;; shows in a window when the compartment is started from a desktop
  ;; session; otherwise "compartment-view" opens one on it.
  (graphics          compartment-graphics
                     (default #f))
  ;; Whether the guest has hardware video decode and encode; needs
  ;; accelerated graphics.  'unset leaves it to the level.
  (video?            compartment-video?
                     (default 'unset))
  ;; 'desktop for the whole desktop in one window, or 'windows for one host
  ;; window per guest window, through waypipe; 'windows needs a vsock-cid and
  ;; a window session in the guest.  'unset leaves it to the level.
  (display           compartment-display
                     (default 'unset))
  ;; Whether the guest has a sound card.  It plays through the PipeWire
  ;; session the compartment is started from, or through its viewer.
  (sound?            compartment-sound?
                     (default #f))
  ;; Whether that sound card can record too.
  (microphone?       compartment-microphone?
                     (default #f))
  ;; USB devices the guest owns while it runs, as "VENDOR:PRODUCT" in
  ;; hexadecimal, such as "32ac:001c".
  (usb-devices       compartment-usb-devices
                     (default '()))
  ;; Clipboard and files between host and guest: 'none, 'explicit or
  ;; 'shared.  'unset leaves it to the level.
  (transfers         compartment-transfers
                     (default 'unset))
  (auto-start?       compartment-auto-start?
                     (default #t))
  ;; Minutes without a viewer after which the compartment is stopped, or #f
  ;; to leave it running.
  (idle-stop         compartment-idle-stop
                     (default #f)))

(define-record-type* <tunnel>
  tunnel make-tunnel
  tunnel?
  ;; Downstream traffic leaves through this interface or not at all.
  (interface   tunnel-interface)                  ;string
  ;; Where downstream DNS queries go; it has to be reachable through the
  ;; tunnel.
  (name-server tunnel-name-server))               ;string
