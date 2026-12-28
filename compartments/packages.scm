(define-module (compartments packages)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (gnu packages admin)
  #:use-module (gnu packages bash)
  #:use-module (gnu packages glib)
  #:use-module (gnu packages gnome)
  #:use-module (gnu packages gstreamer)
  #:use-module (gnu packages gtk)
  #:use-module (gnu packages linux)
  #:use-module (gnu packages pkg-config)
  #:use-module (gnu packages python)
  #:use-module (gnu packages spice)
  #:use-module (gnu packages virtualization)
  #:use-module (guix build-system cargo)
  #:use-module (guix build-system meson)
  #:use-module (guix download)
  #:use-module (guix gexp)
  #:use-module (guix git-download)
  #:use-module (guix packages)
  #:use-module (guix utils))

(define-public virtiofsd
  (package
    (name "virtiofsd")
    (version "1.15.0")
    (source
     (origin
       (method url-fetch)
       (uri (crate-uri "virtiofsd" version))
       (file-name (string-append name "-" version ".tar.gz"))
       (sha256
        (base32 "1kna1s71r2gxy9fpzm70vf28i6z416xb158mjh8vp46l2fw43b5f"))))
    (build-system cargo-build-system)
    (arguments
     `(#:install-source? #f))
    (native-inputs
     (list pkg-config))
    (inputs
     (cons* libcap-ng
            libseccomp
            (cargo-inputs 'virtiofsd
                          #:module '(compartments packages rust-crates))))
    (home-page "https://virtio-fs.gitlab.io/")
    (synopsis "Virtio-fs vhost-user device daemon")
    (description
     "virtiofsd is a vhost-user device daemon that shares a host directory
with a virtual machine over virtio-fs.  It works with any VMM that
implements the vhost-user-fs device, such as QEMU, Cloud Hypervisor and
crosvm.")
    (license (list license:asl2.0 license:bsd-3))))

;; GLib 2.88 for libmks.  Its consumers build against it; the rest of their
;; closure gets it grafted in place of the Guix GLib.
(define glib-next
  (hidden-package
   (package
     (inherit glib)
     (version "2.88.4")
     (source
      (origin
        (inherit (package-source glib))
        (uri (string-append "mirror://gnome/sources/glib/"
                            (version-major+minor version)
                            "/glib-" version ".tar.xz"))
        (sha256
         (base32 "1a65n4r16bb7r78zz2f7kz331kqgrs1phaddj4izx49g7fgidz95")))))))

(define with-glib-next
  (package-input-rewriting
   `((,glib . ,(package (inherit glib) (replacement glib-next))))))

;; libmks needs libdex >= 1.2 with D-Bus support.
(define libdex-next
  (hidden-package
   (package
     (inherit libdex)
     (version "1.2.1")
     (source
      (origin
        (method url-fetch)
        (uri (string-append "mirror://gnome/sources/libdex/"
                            (version-major+minor version)
                            "/libdex-" version ".tar.xz"))
        (sha256
         (base32 "0vxsdjc3hcmldx5ah0rl0rdhqiq59855akqp77g2d9rzsiqp8284"))))
     (arguments
      (list
       #:configure-flags #~'("-Ddocs=true" "-Dgdbus=enabled")
       #:phases
       #~(modify-phases %standard-phases
           ;; test-dbus spawns a message bus, which needs a machine-id.
           (add-after 'unpack 'skip-dbus-test
             (lambda _
               (substitute* "testsuite/meson.build"
                 (("'disable': not have_gdbus_codegen")
                  "'disable': true")))))))
     (native-inputs
      (modify-inputs (package-native-inputs libdex)
        (prepend `(,glib-next "bin") python-minimal)))
     (inputs
      (modify-inputs (package-inputs libdex)
        (replace "glib" glib-next))))))

;; No release has sound yet.
(define libmks/ungrafted
  (let ((revision "0")
        (commit "103803fc2b581d68cf16918cee9a2fa18b47adcc"))
    (package
      (name "libmks")
      (version (git-version "0.1.5" revision commit))
      (source
       (origin
         (method git-fetch)
         (uri (git-reference
               (url "https://gitlab.gnome.org/GNOME/libmks.git")
               (commit commit)))
         (file-name (git-file-name name version))
         (sha256
          (base32 "0za2v5dc3b9zzqbwq2za3q4z443csqhb5qknbbfapiwjn1gqfpx9"))
         (patches (list (local-file "patches/libmks-microphone.patch")))))
      (build-system meson-build-system)
      (arguments
       (list
        #:glib-or-gtk? #t
        #:configure-flags
        #~(list "-Dinstall-tools=true" "-Dintrospection=enabled")))
      (native-inputs
       (list `(,glib-next "bin") gobject-introspection pkg-config vala))
      (propagated-inputs
       (list glib-next gst-plugins-base gstreamer gtk libdex-next vte))
      (home-page "https://gitlab.gnome.org/GNOME/libmks")
      (synopsis "Mouse, keyboard, screen and sound for QEMU")
      (description
       "libmks connects to QEMU over its D-Bus display interface and provides
GTK 4 widgets to show a virtual machine's screen, forward input to it, and
play and record its sound.")
      (license license:lgpl2.1+))))

(define-public libmks
  (with-glib-next libmks/ungrafted))

(define-public compartment-view
  (with-glib-next
   (package
     (name "compartment-view")
     (version "0.1")
     (source (local-file "../viewer" "compartment-view-source"
                         #:recursive? #t))
     (build-system meson-build-system)
     (arguments
      (list
       #:glib-or-gtk? #t
       #:phases
       #~(modify-phases %standard-phases
           (add-after 'install 'wrap-gstreamer
             (lambda* (#:key inputs #:allow-other-keys)
               (wrap-program (string-append #$output "/bin/compartment-view")
                 `("GST_PLUGIN_SYSTEM_PATH" prefix
                   ,(map (lambda (input)
                           (string-append (assoc-ref inputs input)
                                          "/lib/gstreamer-1.0"))
                         '("gstreamer" "gst-plugins-base"
                           "gst-plugins-good" "pipewire")))))))))
     (native-inputs (list pkg-config))
     (inputs (list bash-minimal gst-plugins-good libmks/ungrafted pipewire))
     (home-page "https://git.gofranz.com/franz/guix-compartments")
     (synopsis "Show a compartment's screen and play its sound")
     (description
      "compartment-view opens a window on a compartment that runs under the
host service: its screen, keyboard and mouse, and its sound and microphone
through the desktop session's sound server.")
     (license license:gpl3+))))

;; Guest video decode and encode, VA-API over virgl.
(define virglrenderer/video
  (hidden-package
   (package
     (inherit virglrenderer)
     (source
      (origin
        (inherit (package-source virglrenderer))
        (patches (list (local-file "patches/virglrenderer-video.patch"))))))))

(define-public qemu/video
  (let ((base ((package-input-rewriting
                `((,virglrenderer . ,virglrenderer/video)))
               qemu)))
    (hidden-package
     (package
       (inherit base)
       (source
        (origin
          (inherit (package-source qemu))
          (patches (append (origin-patches (package-source qemu))
                           (list (local-file
                                  "patches/qemu-virgl-video.patch"))))))
       (arguments
        ;; Skip the long test suite; the patch only touches virtio-gpu.
        (substitute-keyword-arguments (package-arguments base)
          ((#:tests? _ #t) #f)))))))
