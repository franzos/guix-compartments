#include <gst/gst.h>
#include <gtk/gtk.h>
#include <libdex.h>
#include <libmks.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>

static GMainLoop *loop;
static gboolean no_window;
static const char *compartment;

/* The clipboard: "explicit" or "shared", and the command that moves text in
   and out of the compartment; unset, there is no clipboard. */
static const char *transfers;
static const char *helper;

/* Text last taken from the guest, and last sent to it. */
static char *pulled;
static char *pushed;

/* Whether a key or button was pressed in the window since it got focus. */
static gboolean pressed;

/* The C or V of a key binding while it is held, which the guest never sees. */
static guint held;

/* One transfer each way at a time; a pull that outlives its deadline is
   killed, and its text, from an older generation, is dropped. */
static gboolean pushing;
static GSubprocess *pulling;
static guint pull_generation;

static void
stop_pipeline (gpointer pipeline)
{
  gst_element_set_state (pipeline, GST_STATE_NULL);
  gst_object_unref (pipeline);
}

static GHashTable *
device_streams (MksDevice *device)
{
  GHashTable *streams = g_object_get_data (G_OBJECT (device), "streams");

  if (streams == NULL)
    {
      streams = g_hash_table_new_full (g_int64_hash, g_int64_equal,
                                       g_free, stop_pipeline);
      g_object_set_data_full (G_OBJECT (device), "streams", streams,
                              (GDestroyNotify) g_hash_table_unref);
    }

  return streams;
}

static void
start_stream (MksDevice *device,
              guint64    id)
{
  GHashTable *streams = device_streams (device);
  GstElement *pipeline, *first, *last, *convert, *resample;

  if (g_hash_table_contains (streams, &id))
    return;

  if (MKS_IS_SPEAKER (device))
    {
      first = mks_speaker_create_gst_source (MKS_SPEAKER (device), id);
      last = gst_element_factory_make ("autoaudiosink", NULL);
    }
  else
    {
      first = gst_element_factory_make ("autoaudiosrc", NULL);
      last = mks_microphone_create_gst_sink (MKS_MICROPHONE (device), id);
    }

  convert = gst_element_factory_make ("audioconvert", NULL);
  resample = gst_element_factory_make ("audioresample", NULL);

  if (first == NULL || last == NULL || convert == NULL || resample == NULL)
    {
      g_printerr ("No sound: a GStreamer element is missing.\n");
      return;
    }

  pipeline = gst_pipeline_new (NULL);
  gst_bin_add_many (GST_BIN (pipeline), first, convert, resample, last, NULL);
  gst_element_link_many (first, convert, resample, last, NULL);
  gst_element_set_state (pipeline, GST_STATE_PLAYING);

  g_hash_table_insert (streams, g_memdup2 (&id, sizeof id), pipeline);
}

static void
on_stream_enabled (MksDevice *device,
                   guint64    id,
                   gboolean   enabled)
{
  if (enabled)
    start_stream (device, id);
  else
    g_hash_table_remove (device_streams (device), &id);
}

static void
on_stream_removed (MksDevice *device,
                   guint64    id)
{
  g_hash_table_remove (device_streams (device), &id);
}

/* Playback that began before this viewer attached announces itself only
   through its samples. */
static void
on_pcm (MksSpeaker *speaker,
        guint64     id,
        GBytes     *bytes,
        gpointer    data)
{
  start_stream (MKS_DEVICE (speaker), id);
}

static void
attach_sound (MksSession *session)
{
  g_autoptr(GListModel) devices = mks_session_list_devices (session);

  for (guint i = 0; i < g_list_model_get_n_items (devices); i++)
    {
      g_autoptr(MksDevice) device = g_list_model_get_item (devices, i);

      if (!MKS_IS_SPEAKER (device) && !MKS_IS_MICROPHONE (device))
        continue;

      g_signal_connect (device, "stream-enabled",
                        G_CALLBACK (on_stream_enabled), NULL);
      g_signal_connect (device, "stream-removed",
                        G_CALLBACK (on_stream_removed), NULL);

      if (MKS_IS_SPEAKER (device))
        mks_speaker_add_pcm_observer (MKS_SPEAKER (device), on_pcm,
                                      NULL, NULL);

      /* Keep the device, and with it its streams, for the session's life. */
      g_object_set_data_full (G_OBJECT (session),
                              MKS_IS_SPEAKER (device) ? "speaker" : "microphone",
                              g_object_ref (device), g_object_unref);
    }
}

/* Text from the guest, as it may go on the host's clipboard: valid UTF-8
   without control characters other than newline and tab. */
static char *
sanitize (GBytes *bytes)
{
  gsize size;
  const char *data = g_bytes_get_data (bytes, &size);
  g_autoptr(GString) text = g_string_sized_new (size);

  for (gsize i = 0; i < size; i++)
    if ((guchar) data[i] >= 0x20 || data[i] == '\n' || data[i] == '\t')
      g_string_append_c (text, data[i]);

  return g_utf8_make_valid (text->str, text->len);
}

static GdkClipboard *
host_clipboard (void)
{
  return gdk_display_get_clipboard (gdk_display_get_default ());
}

static GSubprocess *
run_helper (const char      *verb,
            GSubprocessFlags flags)
{
  g_autoptr(GError) error = NULL;
  GSubprocess *process
    = g_subprocess_new (flags, &error, helper, verb, compartment, NULL);

  if (process == NULL)
    g_printerr ("%s: %s\n", compartment, error->message);

  return process;
}

static void
on_pushed (GObject      *source,
           GAsyncResult *result,
           gpointer      data)
{
  g_autoptr(GError) error = NULL;

  pushing = FALSE;

  if (!g_subprocess_communicate_finish (G_SUBPROCESS (source), result,
                                        NULL, NULL, &error))
    g_printerr ("%s: %s\n", compartment, error->message);
}

static void
on_host_text (GObject      *source,
              GAsyncResult *result,
              gpointer      automatic)
{
  g_autofree char *text
    = gdk_clipboard_read_text_finish (GDK_CLIPBOARD (source), result, NULL);
  g_autoptr(GSubprocess) process = NULL;
  g_autoptr(GBytes) input = NULL;

  /* On focus, nothing new to send: what the guest gave, or what it has. */
  if (text == NULL
      || (automatic && (g_strcmp0 (text, pulled) == 0
                        || g_strcmp0 (text, pushed) == 0))
      || (process = run_helper ("clipboard-in",
                                G_SUBPROCESS_FLAGS_STDIN_PIPE)) == NULL)
    {
      pushing = FALSE;
      return;
    }

  g_free (pushed);
  pushed = g_strdup (text);
  input = g_bytes_new (text, strlen (text));
  g_subprocess_communicate_async (process, input, NULL, on_pushed, NULL);
}

/* Send the host's clipboard text to the guest. */
static void
push (gboolean automatic)
{
  if (pushing)
    return;

  pushing = TRUE;
  gdk_clipboard_read_text_async (host_clipboard (), NULL, on_host_text,
                                 GINT_TO_POINTER (automatic));
}

static void
on_guest_text (GObject      *source,
               GAsyncResult *result,
               gpointer      data)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GBytes) output = NULL;
  g_autofree char *text = NULL;
  guint generation = GPOINTER_TO_UINT (data) >> 1;
  gboolean automatic = GPOINTER_TO_UINT (data) & 1;
  gboolean current = generation == pull_generation;

  if (current)
    g_clear_object (&pulling);

  if (!g_subprocess_communicate_finish (G_SUBPROCESS (source), result,
                                        &output, NULL, &error))
    {
      g_printerr ("%s: %s\n", compartment, error->message);
      return;
    }

  if (!current || !g_subprocess_get_successful (G_SUBPROCESS (source))
      || output == NULL)
    return;

  text = sanitize (output);

  if (*text == '\0')
    return;

  /* On focus, the host has it already: it came from there or from here. */
  if (automatic && (g_strcmp0 (text, pulled) == 0
                    || g_strcmp0 (text, pushed) == 0))
    return;

  gdk_clipboard_set_text (host_clipboard (), text);
  g_free (pulled);
  pulled = g_steal_pointer (&text);
}

static gboolean
on_pull_deadline (gpointer data)
{
  if (pulling != NULL && GPOINTER_TO_UINT (data) == pull_generation)
    {
      g_subprocess_force_exit (pulling);
      g_clear_object (&pulling);
      pull_generation++;
    }

  return G_SOURCE_REMOVE;
}

/* Set the host's clipboard to the guest's text. */
static void
pull (gboolean automatic)
{
  if (pulling != NULL
      || (pulling = run_helper ("clipboard-out",
                                G_SUBPROCESS_FLAGS_STDOUT_PIPE)) == NULL)
    return;

  pull_generation++;
  g_subprocess_communicate_async (pulling, NULL, NULL, on_guest_text,
                                  GUINT_TO_POINTER (pull_generation << 1
                                                    | automatic));
  /* The helper gives up after 10 seconds itself. */
  g_timeout_add_seconds (12, on_pull_deadline,
                         GUINT_TO_POINTER (pull_generation));
}

/* Ctrl+Shift+C and Ctrl+Shift+V, which the guest never sees. */
static gboolean
on_key_pressed (GtkEventControllerKey *controller,
                guint                  keyval,
                guint                  keycode,
                GdkModifierType        state,
                gpointer               data)
{
  GdkModifierType modifiers = GDK_CONTROL_MASK | GDK_SHIFT_MASK
                              | GDK_ALT_MASK | GDK_SUPER_MASK;

  pressed = TRUE;

  /* A repeat of the held key. */
  if (keycode == held)
    return TRUE;

  if ((state & modifiers) != (GDK_CONTROL_MASK | GDK_SHIFT_MASK))
    return FALSE;

  switch (gdk_keyval_to_lower (keyval))
    {
    case GDK_KEY_c:
      pull (FALSE);
      break;
    case GDK_KEY_v:
      push (FALSE);
      break;
    default:
      return FALSE;
    }

  held = keycode;
  return TRUE;
}

/* "key-released" can't stop an event; this can. */
static gboolean
on_key_event (GtkEventControllerLegacy *controller,
              GdkEvent                 *event,
              gpointer                  data)
{
  if (gdk_event_get_event_type (event) != GDK_KEY_RELEASE
      || held == 0 || gdk_key_event_get_keycode (event) != held)
    return FALSE;

  held = 0;
  return TRUE;
}

static void
push_on_focus (gpointer data)
{
  push (TRUE);
}

/* GtkWindow's is-active doesn't follow keyboard focus on every compositor;
   the toplevel's state does. */
static void
on_state (GdkToplevel *toplevel,
          GParamSpec  *pspec,
          gpointer     data)
{
  static gboolean focused;
  gboolean now = (gdk_toplevel_get_state (toplevel)
                  & GDK_TOPLEVEL_STATE_FOCUSED) != 0;

  if (now == focused)
    return;

  focused = now;

  if (focused)
    pressed = FALSE;
  /* The compositor announces its selection around the focus change. */
  if (focused)
    g_timeout_add_once (250, push_on_focus, NULL);
  /* Compositors take a selection only with the serial of a recent input. */
  else if (pressed)
    pull (TRUE);
}

static void
on_click (GtkGestureClick *gesture,
          int              count,
          double           x,
          double           y,
          gpointer         data)
{
  pressed = TRUE;
}

static void
on_realize (GtkWidget *window,
            gpointer   data)
{
  g_signal_connect (gtk_native_get_surface (GTK_NATIVE (window)),
                    "notify::state", G_CALLBACK (on_state), NULL);
}

static void
attach_clipboard (GtkWidget *window)
{
  GtkEventController *keys = gtk_event_controller_key_new ();
  GtkEventController *releases = gtk_event_controller_legacy_new ();

  gtk_event_controller_set_propagation_phase (keys, GTK_PHASE_CAPTURE);
  g_signal_connect (keys, "key-pressed", G_CALLBACK (on_key_pressed), NULL);
  gtk_widget_add_controller (window, keys);
  gtk_event_controller_set_propagation_phase (releases, GTK_PHASE_CAPTURE);
  g_signal_connect (releases, "event", G_CALLBACK (on_key_event), NULL);
  gtk_widget_add_controller (window, releases);

  if (g_str_equal (transfers, "shared"))
    {
      GtkGesture *click = gtk_gesture_click_new ();

      gtk_gesture_single_set_button (GTK_GESTURE_SINGLE (click), 0);
      gtk_event_controller_set_propagation_phase (GTK_EVENT_CONTROLLER (click),
                                                  GTK_PHASE_CAPTURE);
      g_signal_connect (click, "pressed", G_CALLBACK (on_click), NULL);
      gtk_widget_add_controller (window, GTK_EVENT_CONTROLLER (click));
      g_signal_connect (window, "realize", G_CALLBACK (on_realize), NULL);
    }
}

static void
on_session (GObject      *source,
            GAsyncResult *result,
            gpointer      data)
{
  g_autoptr(GError) error = NULL;
  MksSession *session = mks_session_new_finish (result, &error);
  GtkWidget *window, *display;

  if (session == NULL)
    {
      g_printerr ("%s: %s\n", compartment, error->message);
      g_main_loop_quit (loop);
      return;
    }

  attach_sound (session);

  if (no_window)
    return;

  display = mks_display_new ();
  g_object_bind_property (session, "primary-screen", display, "screen",
                          G_BINDING_SYNC_CREATE);

  window = gtk_window_new ();
  gtk_window_set_title (GTK_WINDOW (window), compartment);
  gtk_window_set_default_size (GTK_WINDOW (window), 1280, 800);
  gtk_window_set_child (GTK_WINDOW (window), display);
  g_object_set_data_full (G_OBJECT (window), "session", session,
                          g_object_unref);
  g_signal_connect_swapped (window, "close-request",
                            G_CALLBACK (g_main_loop_quit), loop);

  if (transfers != NULL && helper != NULL)
    attach_clipboard (window);

  gtk_window_present (GTK_WINDOW (window));
}

int
main (int   argc,
      char *argv[])
{
  g_autoptr(GDBusConnection) connection = NULL;
  g_autoptr(MksTransport) transport = NULL;
  g_autoptr(GError) error = NULL;
  g_autofree char *address = NULL;
  const char *directory = g_getenv ("COMPARTMENTS_RUNTIME_DIRECTORY");
  int i;

  for (i = 1; i < argc - 1; i++)
    if (g_str_equal (argv[i], "--no-window"))
      no_window = TRUE;
    else if (g_str_has_prefix (argv[i], "--transfers="))
      transfers = argv[i] + strlen ("--transfers=");
    else if (g_str_has_prefix (argv[i], "--helper="))
      helper = argv[i] + strlen ("--helper=");
    else
      break;

  if (i != argc - 1
      || (transfers != NULL && !g_str_equal (transfers, "explicit")
          && !g_str_equal (transfers, "shared")))
    {
      g_printerr ("Usage: compartment-view [--no-window] \
[--transfers=explicit|shared --helper=COMMAND] NAME\n");
      return 1;
    }

  compartment = argv[argc - 1];

  /* Without a window there is nothing to close: go with whoever started it. */
  if (no_window)
    prctl (PR_SET_PDEATHSIG, SIGTERM);

  gst_init (NULL, NULL);
  dex_init ();
  gtk_init ();
  mks_init ();

  address = g_strdup_printf ("unix:path=%s/%s/display-bus.sock",
                             directory ? directory : "/run/compartments",
                             compartment);
  connection = g_dbus_connection_new_for_address_sync
    (address,
     G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT
     | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
     NULL, NULL, &error);

  if (connection == NULL)
    {
      g_printerr ("%s: %s\n", compartment, error->message);
      return 1;
    }

  loop = g_main_loop_new (NULL, FALSE);

  if (no_window)
    g_signal_connect_swapped (connection, "closed",
                              G_CALLBACK (g_main_loop_quit), loop);
  transport = mks_dbus_transport_new (connection, "org.qemu");
  mks_session_new_async (transport, NULL, on_session, NULL);
  g_main_loop_run (loop);

  return 0;
}
