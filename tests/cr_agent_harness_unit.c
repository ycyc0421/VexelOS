/* Standalone offline checks for the native harness, without a broker or a guest. */
#define main harness_main
#include "cr_agent_harness.c"
#undef main
#include <assert.h>

static void check_utf8(void) {
    Buffer empty = {0};
    assert(!problem_is_safe_utf8(NULL));
    assert(!problem_is_safe_utf8(&empty));
    const char *invalid[] = {
        "", "%PDF-1.7", "\x80", "\xc0\x80", "\xc2", "\xe0\x80\x80",
        "\xed\xa0\x80", "\xf0\x90\x80", "\xf4\x90\x80\x80", "\xff"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        Buffer problem = {.data = (char *)invalid[i], .length = strlen(invalid[i])};
        assert(!problem_is_safe_utf8(&problem));
    }
    char text[] = "中文�\xf4\x8f\xbf\xbf";
    Buffer problem = {.data = text, .length = sizeof(text) - 1};
    assert(problem_is_safe_utf8(&problem));
    problem.length++;
    assert(!problem_is_safe_utf8(&problem));
}

static void check_session(const char *kind, const char *languages, const char *expected) {
    Buffer result = {0};
    Session session = {0};
    assert(buffer_append_format(&result,
        "{\"judge_kind\":\"%s\",\"problems\":[{\"max_points\":100,\"id\":\"A-1\"},"
        "{\"id\":\"B\",\"max_points\":50}],\"allowed_languages\":%s,"
        "\"materials\":{\"attachments\":[],\"pdf_path\":\"/inputs/problems.pdf\"},"
        "\"rules\":{\"max_submissions\":1,\"max_turns\":1,\"remaining_ms\":5000}}",
        kind, languages) == 0);
    int rc = select_session(result.data, &session);
    if (expected) {
        assert(rc == 0 && !strcmp(session.problem, "A-1"));
        assert(session.rounds == 1 && !strcmp(session.language, expected));
    } else {
        assert(rc != 0);
    }
    buffer_free(&result);
}

int main(void) {
    check_utf8();
    check_session("codeforces", "[\"cpp17\",\"C11\"]", "C11");
    check_session("qoj", "[\"C11\",\"c\"]", "c");
    check_session("local", "[\"c\"]", NULL);
    check_session("hydro", "[\"cpp17\"]", NULL);
    check_session("vjudge", "[]", NULL);

    /* A directory read error must prevent fallback to the readable second path. */
    const char *paths[] = {".", "/dev/null"};
    Buffer data = {0};
    assert(read_first_file(paths, 2, MAX_INPUT_BYTES, &data, NULL) < 0);
    assert(extract_json_string("{\"nested\":{\"verdict\":\"AC\"},\"verdict\":\"\"}",
                               "verdict", &data) == 0 && data.length == 0);
    buffer_free(&data);
    return 0;
}
