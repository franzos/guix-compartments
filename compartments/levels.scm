;;; Security levels.
;;;
;;; A level, 'min, 'med or 'max, supplies defaults for the options a
;;; compartment leaves to it, and turns some option values into violations
;;; that fail unless the compartment lists the option in its exceptions.
;;; A compartment's own level replaces the host's.  Resolving fills in every
;;; option, records the effective level, and checks the result, so what comes
;;; out is complete and coherent, and resolving it again changes nothing.
;;;
;;; Transfers other than 'none let the host copy files in and out of a guest
;;; that runs the transfers agent; display 'windows also shares the host's
;;; clipboard with its windows.

(define-module (compartments levels)
  #:use-module (compartments records)
  #:use-module (guix diagnostics)
  #:use-module (guix i18n)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (ice-9 regex)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-34)
  #:export (%level-defaults
            resolve-compartment
            check-compartment
            resolve-configuration
            extend-configuration))

(define %level-defaults
  ;; The values a level gives the options a compartment leaves to it.  video?
  ;; applies to accelerated graphics only.
  '((min (graphics . accelerated)
         (video? . #t)
         (display . desktop)
         (transfers . shared))
    (med (graphics . software)
         (video? . #f)
         (display . desktop)
         (transfers . explicit))
    (max (graphics . software)
         (video? . #f)
         (display . desktop)
         (transfers . explicit))))

(define %level-violations
  ;; At med, video? #t needs accelerated graphics, which graphics covers.
  '((min)
    (med graphics display)
    (max graphics video? usb-devices display transfers)))

(define %levels (map car %level-defaults))

(define %roles '(desktop admin))

(define %exceptions '(graphics video? usb-devices display transfers))

(define (violates? option compartment)
  (case option
    ((graphics)    (eq? (compartment-graphics compartment) 'accelerated))
    ((display)     (eq? (compartment-display compartment) 'windows))
    ((video?)      (eq? (compartment-video? compartment) #t))
    ((usb-devices) (pair? (compartment-usb-devices compartment)))
    ((transfers)   (eq? (compartment-transfers compartment) 'shared))))

(define (option-value option compartment)
  (case option
    ((graphics)    (compartment-graphics compartment))
    ((video?)      (compartment-video? compartment))
    ((usb-devices) (compartment-usb-devices compartment))
    ((display)     (compartment-display compartment))
    ((transfers)   (compartment-transfers compartment))))

(define (level-default level option)
  (assq-ref (assq-ref %level-defaults level) option))

(define (fail compartment message . arguments)
  (raise (formatted-message (G_ "compartment ~s: ~a")
                            (compartment-name compartment)
                            (apply format #f message arguments))))

(define (source value)
  "Return VALUE as it is written in a compartment declaration."
  (if (or (symbol? value) (pair? value))
      (format #f "'~s" value)
      (format #f "~s" value)))

(define (check-level level)
  (unless (memq level %levels)
    (raise (formatted-message (G_ "unknown level ~a; use 'min, 'med or 'max")
                              (source level)))))

(define (check-role role)
  (unless (memq role %roles)
    (raise (formatted-message
            (G_ "unknown host role ~a; use 'desktop or 'admin")
            (source role)))))

(define* (check-compartment compartment #:key (role 'desktop))
  "Raise an error if COMPARTMENT, a resolved compartment on a host with ROLE,
combines options that do not work together, or has an option its level does
not allow and its exceptions do not list."
  (let ((level      (compartment-level compartment))
        (graphics   (compartment-graphics compartment))
        (display    (compartment-display compartment))
        (transfers  (compartment-transfers compartment))
        (exceptions (compartment-exceptions compartment)))
    ;; The name ends up in file names, a service name and command lines.
    (unless (and (string? (compartment-name compartment))
                 (string-match "^[a-z0-9][a-z0-9-]*$"
                               (compartment-name compartment)))
      (fail compartment "the name may only have lowercase letters, digits \
and hyphens, and can't start with a hyphen"))
    (unless (memq level %levels)
      (fail compartment "unknown level ~a; use 'min, 'med or 'max"
            (source level)))
    (check-role role)
    (unless (memq graphics '(#f software accelerated))
      (fail compartment "unknown graphics ~a; use #f, #t, 'software or \
'accelerated" (source graphics)))
    (unless (boolean? (compartment-video? compartment))
      (fail compartment "video? is ~a; use #t or #f"
            (source (compartment-video? compartment))))
    (unless (memq display '(desktop windows))
      (fail compartment "unknown display ~a; use 'desktop or 'windows"
            (source display)))
    (unless (memq transfers '(none explicit shared))
      (fail compartment "unknown transfers ~a; use 'none, 'explicit or \
'shared" (source transfers)))
    (for-each (lambda (option)
                (unless (memq option %exceptions)
                  (fail compartment "unknown exception ~a; use graphics, \
video?, usb-devices, display or transfers" (source option))))
              exceptions)
    (when (and (compartment-video? compartment)
               (not (eq? graphics 'accelerated)))
      (fail compartment "video? #t needs (graphics 'accelerated)"))
    (when (and (compartment-microphone? compartment)
               (not (compartment-sound? compartment)))
      (fail compartment "microphone? #t needs (sound? #t)"))
    (when (and (compartment-writable-store? compartment)
               (not (and (compartment-state-size compartment)
                         (compartment-state-mount-point compartment))))
      (fail compartment "writable-store? #t needs a state volume; set \
state-size"))
    (let ((idle-stop (compartment-idle-stop compartment)))
      (unless (or (not idle-stop)
                  (and (exact-integer? idle-stop) (positive? idle-stop)))
        (fail compartment "idle-stop is ~a; use #f or a number of minutes"
              (source idle-stop)))
      (when (and idle-stop (not graphics))
        (fail compartment "idle-stop needs graphics")))
    (when (and (not graphics) (eq? display 'windows))
      (fail compartment "display 'windows needs graphics"))
    (when (and (eq? display 'windows) (not (compartment-vsock-cid compartment)))
      (fail compartment "display 'windows needs a vsock-cid"))
    (when (and (eq? display 'windows) (not (eq? transfers 'shared)))
      (fail compartment "display 'windows shares the clipboard; it needs \
(transfers 'shared), not ~a" (source transfers)))
    (when (and (not graphics) (not (eq? transfers 'none)))
      (fail compartment "transfers ~a needs graphics" (source transfers)))
    (for-each (lambda (option)
                (when (and (violates? option compartment)
                           (not (memq option exceptions)))
                  (fail compartment "~a ~a is not allowed at level ~a; set \
(level '~a) or (exceptions '(~a))"
                        option (source (option-value option compartment))
                        level (allowed-level option) option)))
              (assq-ref %level-violations level))))

(define (allowed-level option)
  "Return the highest level at which OPTION is never a violation."
  ;; video? #t comes with accelerated graphics.
  (let ((options (if (eq? option 'video?) '(video? graphics) (list option))))
    (find (lambda (level)
            (not (any (lambda (option)
                        (memq option (assq-ref %level-violations level)))
                      options)))
          (reverse %levels))))

(define* (resolve-compartment record #:optional (level 'med)
                              #:key (role 'desktop))
  "Return RECORD, a compartment, with its level, its own or else LEVEL, and
every option it leaves to the level resolved, after checking it for a host
with ROLE."
  (check-level level)
  (let* ((level    (or (compartment-level record) level))
         (graphics (match (compartment-graphics record)
                     ;; Windows go through waypipe without the GPU, which an
                     ;; accelerated screen would expose for nothing.
                     (#t (if (eq? (compartment-display record) 'windows)
                             'software
                             (level-default level 'graphics)))
                     (graphics graphics)))
         ;; Headless leaves nothing to the level.
         (default  (lambda (value option headless)
                     (cond ((not (eq? value 'unset)) value)
                           (graphics (level-default level option))
                           (else headless))))
         (resolved
          (compartment
            (inherit record)
            (level level)
            (graphics graphics)
            (video? (match (compartment-video? record)
                      ('unset (and (eq? graphics 'accelerated)
                                   (level-default level 'video?)))
                      (video? video?)))
            (display (default (compartment-display record) 'display 'desktop))
            (transfers (if (and (eq? (compartment-transfers record) 'unset)
                                (eq? (compartment-display record) 'windows))
                           'shared
                           (default (compartment-transfers record) 'transfers
                                    'none))))))
    (check-compartment resolved #:role role)
    resolved))

(define (resolve-configuration configuration)
  "Return the compartments of CONFIGURATION, resolved and checked, in order."
  (let ((level (compartments-configuration-level configuration))
        (role  (compartments-configuration-role configuration)))
    (check-level level)
    (check-role role)
    (when (eq? role 'admin)
      (raise (formatted-message (G_ "host role 'admin is not implemented"))))
    (map (lambda (compartment)
           (resolve-compartment compartment level #:role role))
         (compartments-configuration-compartments configuration))))

(define (extend-configuration configuration compartments)
  "Return CONFIGURATION with COMPARTMENTS appended to its compartments."
  (compartments-configuration
    (inherit configuration)
    (compartments (append (compartments-configuration-compartments
                           configuration)
                          compartments))))
