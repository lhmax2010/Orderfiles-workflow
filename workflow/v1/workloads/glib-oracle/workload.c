/* Deterministic training and independently selected GLib/GIO evaluation. */
#include <gio/gio.h>
#include <gmodule.h>
#include <string.h>

static void activated(GSimpleAction *action, GVariant *parameter, gpointer data)
{
    g_assert_cmpstr(g_action_get_name(G_ACTION(action)), ==, "start");
    g_assert_cmpstr(g_variant_get_string(parameter, NULL), ==, "ready");
    ++*(guint *)data;
}

static gboolean finish_timeout(gpointer loop)
{
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

static void check_files(const char *directory)
{
    GError *error = NULL;
    GFile *root = g_file_new_for_path(directory);
    GFileEnumerator *entries = g_file_enumerate_children(root, G_FILE_ATTRIBUTE_STANDARD_NAME,
                                                        G_FILE_QUERY_INFO_NONE, NULL, &error);
    g_assert_no_error(error);
    GHashTable *files = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GFileInfo *info;
    while ((info = g_file_enumerator_next_file(entries, NULL, &error)) != NULL) {
        g_hash_table_add(files, g_strdup(g_file_info_get_name(info)));
        g_object_unref(info);
    }
    g_assert_no_error(error);
    g_assert_cmpuint(g_hash_table_size(files), ==, 2);
    g_assert_true(g_hash_table_contains(files, "settings.ini"));
    g_assert_true(g_hash_table_contains(files, "payload.txt"));
    GFile *file = g_file_get_child(root, "payload.txt");
    char *body = NULL;
    gsize size = 0;
    g_assert_true(g_file_load_contents(file, NULL, &body, &size, NULL, &error));
    g_assert_no_error(error);
    g_assert_cmpuint(size, ==, 6);
    g_assert_cmpmem(body, size, "alpha\n", 6);
    g_free(body);
    g_object_unref(file);
    file = g_file_get_child(root, "settings.ini");
    g_assert_true(g_file_load_contents(file, NULL, &body, &size, NULL, &error));
    g_assert_no_error(error);
    GKeyFile *key = g_key_file_new();
    g_assert_true(g_key_file_load_from_data(key, body, size, G_KEY_FILE_NONE, &error));
    g_assert_no_error(error);
    g_assert_cmpint(g_key_file_get_integer(key, "layout", "jobs", &error), ==, 3);
    g_assert_no_error(error);
    g_key_file_unref(key);
    g_free(body);
    g_hash_table_unref(files);
    g_object_unref(file);
    g_object_unref(entries);
    g_object_unref(root);
}

static void train(const char *directory)
{
    guint count = 0;
    g_type_ensure(G_TYPE_SIMPLE_ACTION);
    g_assert_true(g_module_supported());
    GSimpleAction *action = g_simple_action_new("start", G_VARIANT_TYPE_STRING);
    g_signal_connect(action, "activate", G_CALLBACK(activated), &count);
    GVariant *argument = g_variant_ref_sink(g_variant_new_string("ready"));
    g_action_activate(G_ACTION(action), argument);
    g_variant_unref(argument);
    g_assert_cmpuint(count, ==, 1);
    g_object_unref(action);

    GMainContext *context = g_main_context_new();
    GMainLoop *loop = g_main_loop_new(context, FALSE);
    GSource *timer = g_timeout_source_new(1);
    g_source_set_callback(timer, finish_timeout, loop, NULL);
    g_source_attach(timer, context);
    g_main_loop_run(loop);
    g_source_unref(timer);
    g_main_loop_unref(loop);
    g_main_context_unref(context);

    check_files(directory);
    GSettings *settings = g_settings_new("org.tizen.orderfile.study");
    g_assert_cmpint(g_settings_get_int(settings, "limit"), ==, 7);
    g_assert_true(g_settings_set_int(settings, "limit", 13));
    g_assert_cmpint(g_settings_get_int(settings, "limit"), ==, 13);
    g_object_unref(settings);
    g_assert_true(g_dbus_is_supported_address("unix:path=/tmp/orderfile-no-daemon", NULL));
    g_assert_false(g_dbus_is_address("broken"));
    g_print("train: signal=1 timer=1 files=2 bytes=6 jobs=3 settings=13 dbus-parse=1\n");
}

static void held_out(void)
{
    GError *error = NULL;
    g_assert_true(g_module_supported());
    GFile *file = g_file_new_for_uri("file:///orderfile-heldout/data%20set.txt");
    char *name = g_file_get_basename(file);
    g_assert_cmpstr(name, ==, "data set.txt");
    g_free(name);
    g_object_unref(file);
    GInputStream *input = g_memory_input_stream_new_from_data("line1\nline2\n", 12, NULL);
    GDataInputStream *data = g_data_input_stream_new(input);
    for (guint i = 1; i <= 2; ++i) {
        gsize size = 0;
        char *line = g_data_input_stream_read_line(data, &size, NULL, &error);
        char *expected = g_strdup_printf("line%u", i);
        g_assert_no_error(error);
        g_assert_cmpuint(size, ==, 5);
        g_assert_cmpstr(line, ==, expected);
        g_free(line);
        g_free(expected);
    }
    g_assert_null(g_data_input_stream_read_line(data, NULL, NULL, &error));
    g_assert_no_error(error);
    g_object_unref(data);
    g_object_unref(input);

    GVariant *pair = g_variant_parse(G_VARIANT_TYPE("(si)"), "('heldout', 21)", NULL, NULL, &error);
    const char *label = NULL;
    gint count = 0;
    g_assert_no_error(error);
    g_variant_get(pair, "(&si)", &label, &count);
    g_assert_cmpstr(label, ==, "heldout");
    g_assert_cmpint(count, ==, 21);
    g_variant_unref(pair);
    g_print("held-out: uri=1 stream-lines=2 variant=21\n");
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "held-out") == 0)
        held_out();
    else if (argc == 3 && strcmp(argv[1], "train") == 0)
        train(argv[2]);
    else
        return 2;
    return 0;
}
