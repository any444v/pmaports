/*
 * fprint-unlock: unlock the Phosh lock screen with a fingerprint.
 *
 * Runs in the user's graphical session (XDG autostart). While logind says the
 * session is locked (LockedHint, which Phosh sets when it locks), it keeps an
 * fprintd verification of any enrolled finger running on the default device.
 * A match unlocks the session through logind (Session.Unlock, which Phosh
 * follows) and turns the screen on (org.gnome.ScreenSaver.SetActive false), so
 * a touch also works with the screen off.
 *
 * After FAILS_PAUSE fingers that do not match it rests for PAUSE_S seconds,
 * after FAILS_MAX in one lock it stops until the session is unlocked with the
 * PIN. Unlocking with the PIN stops the verification.
 *
 *   cc -O2 -Wall -Wextra -Wno-unused-parameter -o fprint-unlock fprint-unlock.c \
 *       $(pkg-config --cflags --libs gio-2.0)
 *   fprint-unlock [-v]
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <string.h>

#include <gio/gio.h>

#define LOGIN_NAME       "org.freedesktop.login1"
#define LOGIN_PATH       "/org/freedesktop/login1"
#define LOGIN_MANAGER    "org.freedesktop.login1.Manager"
#define LOGIN_SESSION    "org.freedesktop.login1.Session"
#define FPRINT_NAME      "net.reactivated.Fprint"
#define FPRINT_MANAGER   "net.reactivated.Fprint.Manager"
#define FPRINT_DEVICE    "net.reactivated.Fprint.Device"
#define PROPS            "org.freedesktop.DBus.Properties"

#define FAILS_PAUSE      5
#define FAILS_MAX        20
#define PAUSE_S          30
#define RETRY_S          3
#define RETRIES_MAX      5

typedef struct {
  GDBusConnection *sys, *ses;
  char            *session;  /* logind session object */
  char            *device;   /* fprintd device object, while it is claimed */
  gboolean         locked, verifying;
  int              fails, retries;
  guint            timer;
} App;

static gboolean start (App *a);

static gboolean
call (GDBusConnection *c, const char *name, const char *path, const char *iface,
      const char *method, GVariant *args, GVariant **out, GError **err)
{
  GVariant *r = g_dbus_connection_call_sync (c, name, path, iface, method, args, NULL,
                                             G_DBUS_CALL_FLAGS_NONE, -1, NULL, err);

  if (!r)
    return FALSE;
  if (out)
    *out = r;
  else
    g_variant_unref (r);
  return TRUE;
}

static void
stop (App *a)
{
  g_autoptr (GError) err = NULL;

  if (!a->device)
    return;
  if (a->verifying)
    call (a->sys, FPRINT_NAME, a->device, FPRINT_DEVICE, "VerifyStop", NULL, NULL, NULL);
  a->verifying = FALSE;
  if (!call (a->sys, FPRINT_NAME, a->device, FPRINT_DEVICE, "Release", NULL, NULL, &err))
    g_debug ("Release: %s", err->message);
  g_clear_pointer (&a->device, g_free);
}

static gboolean
on_timer (gpointer data)
{
  App *a = data;

  a->timer = 0;
  if (a->locked)
    start (a);
  return G_SOURCE_REMOVE;
}

static void
later (App *a, guint seconds)
{
  g_clear_handle_id (&a->timer, g_source_remove);
  a->timer = g_timeout_add_seconds (seconds, on_timer, a);
}

/* Claim the device and start a verification; on a failure that may pass, try
 * again a few times */
static gboolean
start (App *a)
{
  g_autoptr (GError) err = NULL;
  GVariant *r;

  if (!a->device) {
    if (!call (a->sys, FPRINT_NAME, "/net/reactivated/Fprint/Manager", FPRINT_MANAGER,
               "GetDefaultDevice", NULL, &r, &err))
      goto fail;
    g_variant_get (r, "(o)", &a->device);
    g_variant_unref (r);
    if (!call (a->sys, FPRINT_NAME, a->device, FPRINT_DEVICE, "Claim",
               g_variant_new ("(s)", ""), NULL, &err)) {
      g_clear_pointer (&a->device, g_free);
      goto fail;
    }
  }
  if (!call (a->sys, FPRINT_NAME, a->device, FPRINT_DEVICE, "VerifyStart",
             g_variant_new ("(s)", "any"), NULL, &err)) {
    stop (a);
    goto fail;
  }
  a->verifying = TRUE;
  a->retries = 0;
  g_debug ("Verifying on %s", a->device);
  return TRUE;

fail:
  if (g_dbus_error_is_remote_error (err)) {
    g_autofree char *name = g_dbus_error_get_remote_error (err);

    if (g_strcmp0 (name, "net.reactivated.Fprint.Error.NoEnrolledPrints") == 0) {
      g_debug ("No enrolled fingers");
      return FALSE;
    }
  }
  g_message ("Cannot verify: %s", err->message);
  if (++a->retries <= RETRIES_MAX)
    later (a, RETRY_S);
  return FALSE;
}

static void
unlock (App *a)
{
  g_autoptr (GError) err = NULL;

  g_message ("Finger matched, unlocking");
  if (!call (a->sys, LOGIN_NAME, a->session, LOGIN_SESSION, "Unlock", NULL, NULL, &err)) {
    g_warning ("Unlock: %s", err->message);
    g_clear_error (&err);
  }
  if (a->ses && !call (a->ses, "org.gnome.ScreenSaver", "/org/gnome/ScreenSaver",
                       "org.gnome.ScreenSaver", "SetActive", g_variant_new ("(b)", FALSE),
                       NULL, &err))
    g_warning ("Screen on: %s", err->message);
}

static void
on_verify_status (GDBusConnection *c, const char *sender, const char *path,
                  const char *iface, const char *signal, GVariant *params, gpointer data)
{
  App *a = data;
  const char *result;
  gboolean done;

  if (!a->verifying || g_strcmp0 (path, a->device) != 0)
    return;
  g_variant_get (params, "(&sb)", &result, &done);
  g_debug ("%s%s", result, done ? " (done)" : "");
  if (!done)
    return;     /* retry-scan, finger-not-centered, ...: fprintd goes on */

  call (a->sys, FPRINT_NAME, a->device, FPRINT_DEVICE, "VerifyStop", NULL, NULL, NULL);
  a->verifying = FALSE;
  if (strcmp (result, "verify-match") == 0) {
    stop (a);
    unlock (a);
    return;
  }
  if (strcmp (result, "verify-no-match") != 0) {
    /* disconnected, unknown-error: start over with the device */
    stop (a);
    if (a->locked && ++a->retries <= RETRIES_MAX)
      later (a, RETRY_S);
    return;
  }
  a->fails++;
  if (a->fails >= FAILS_MAX) {
    g_message ("%d fingers did not match, waiting for the PIN", a->fails);
    stop (a);
  } else if (a->fails % FAILS_PAUSE == 0) {
    g_message ("%d fingers did not match, resting %d s", a->fails, PAUSE_S);
    stop (a);
    later (a, PAUSE_S);
  } else if (a->locked) {
    start (a);
  }
}

static void
set_locked (App *a, gboolean locked)
{
  if (locked == a->locked)
    return;
  g_debug ("Session %s", locked ? "locked" : "unlocked");
  a->locked = locked;
  a->fails = 0;
  a->retries = 0;
  g_clear_handle_id (&a->timer, g_source_remove);
  if (locked)
    start (a);
  else
    stop (a);
}

static void
on_session_props (GDBusConnection *c, const char *sender, const char *path,
                  const char *iface, const char *signal, GVariant *params, gpointer data)
{
  App *a = data;
  g_autoptr (GVariant) changed = NULL;
  gboolean locked;

  changed = g_variant_get_child_value (params, 1);
  if (g_variant_lookup (changed, "LockedHint", "b", &locked))
    set_locked (a, locked);
}

static void
on_fprintd_vanished (GDBusConnection *c, const char *name, gpointer data)
{
  App *a = data;

  if (!a->device)
    return;
  g_message ("fprintd went away");
  g_clear_pointer (&a->device, g_free);
  a->verifying = FALSE;
  if (a->locked && ++a->retries <= RETRIES_MAX)
    later (a, RETRY_S);
}

int
main (int argc, char **argv)
{
  g_autoptr (GError) err = NULL;
  g_autoptr (GMainLoop) loop = NULL;
  const char *id = g_getenv ("XDG_SESSION_ID");
  App a = { 0 };
  GVariant *r, *v;

  if (argc > 1 && strcmp (argv[1], "-v") == 0)
    g_log_set_debug_enabled (TRUE);

  a.sys = g_bus_get_sync (G_BUS_TYPE_SYSTEM, NULL, &err);
  if (!a.sys)
    g_error ("System bus: %s", err->message);
  a.ses = g_bus_get_sync (G_BUS_TYPE_SESSION, NULL, NULL);

  if (!call (a.sys, LOGIN_NAME, LOGIN_PATH, LOGIN_MANAGER, "GetSession",
             g_variant_new ("(s)", id ? id : "auto"), &r, &err))
    g_error ("Session %s: %s", id ? id : "auto", err->message);
  g_variant_get (r, "(o)", &a.session);
  g_variant_unref (r);
  g_debug ("Session %s", a.session);

  g_dbus_connection_signal_subscribe (a.sys, LOGIN_NAME, PROPS, "PropertiesChanged",
                                      a.session, LOGIN_SESSION, G_DBUS_SIGNAL_FLAGS_NONE,
                                      on_session_props, &a, NULL);
  g_dbus_connection_signal_subscribe (a.sys, FPRINT_NAME, FPRINT_DEVICE, "VerifyStatus",
                                      NULL, NULL, G_DBUS_SIGNAL_FLAGS_NONE,
                                      on_verify_status, &a, NULL);
  g_bus_watch_name_on_connection (a.sys, FPRINT_NAME, G_BUS_NAME_WATCHER_FLAGS_NONE,
                                  NULL, on_fprintd_vanished, &a, NULL);

  if (call (a.sys, LOGIN_NAME, a.session, PROPS, "Get",
            g_variant_new ("(ss)", LOGIN_SESSION, "LockedHint"), &r, &err)) {
    g_variant_get (r, "(v)", &v);
    set_locked (&a, g_variant_get_boolean (v));
    g_variant_unref (v);
    g_variant_unref (r);
  } else {
    g_warning ("LockedHint: %s", err->message);
  }

  loop = g_main_loop_new (NULL, FALSE);
  g_main_loop_run (loop);
  return 0;
}
