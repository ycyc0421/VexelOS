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

static void check_sample_pairs(void) {
    const SamplePaths paths[] = {
        {"attachments/sample.in", "attachments/sample.out"},
        {"sample.in", "sample.out"},
    };
    Buffer input = {0}, expected = {0};
    assert(mkdir("attachments", 0700) == 0);
    assert(!load_samples(paths, &input, &expected));
    assert(write_file("sample.in", "1", 1) == 0);
    assert(!load_samples(paths, &input, &expected));
    assert(write_file("sample.out", "2", 1) == 0);
    assert(load_samples(paths, &input, &expected) == paths[1].input);
    assert(!strcmp(input.data, "1") && !strcmp(expected.data, "2"));

    /* A complete flat pair must not mask either missing attachment. */
    assert(write_file(paths[0].input, "3", 1) == 0);
    assert(!load_samples(paths, &input, &expected));
    assert(write_file(paths[0].output, "4", 1) == 0);
    assert(load_samples(paths, &input, &expected) == paths[0].input);
    assert(!strcmp(input.data, "3") && !strcmp(expected.data, "4"));
    assert(unlink(paths[0].input) == 0);
    assert(!load_samples(paths, &input, &expected));
    assert(unlink(paths[0].output) == 0);

    /* Directory read errors are fatal even when the other attachment is absent. */
    assert(mkdir(paths[0].output, 0700) == 0);
    assert(!load_samples(paths, &input, &expected));
    assert(rmdir(paths[0].output) == 0);
    assert(rmdir("attachments") == 0);
    assert(unlink("sample.in") == 0 && unlink("sample.out") == 0);
    buffer_free(&input);
    buffer_free(&expected);
}

static void check_tmpdir(void) {
    assert(setenv("TMPDIR", ".tmp", 1) == 0);
    assert(prepare_tmpdir(".tmp") == 0);
    assert(rmdir(".tmp") == 0);
    assert(unsetenv("TMPDIR") == 0);
    assert(prepare_tmpdir(".tmp") == 0);
    const char *tmpdir = getenv("TMPDIR");
    assert(tmpdir && !strcmp(tmpdir, ".tmp"));
    assert(rmdir(".tmp") == 0);
    assert(write_file(".tmp", "", 0) == 0);
    assert(prepare_tmpdir(".tmp") < 0 && errno == ENOTDIR);
    assert(setenv("TMPDIR", "external", 1) == 0);
    assert(prepare_tmpdir(".tmp") == 0);
    tmpdir = getenv("TMPDIR");
    assert(tmpdir && !strcmp(tmpdir, "external"));
    assert(unlink(".tmp") == 0);
}

int main(void) {
    check_utf8();
    check_session("codeforces", "[\"cpp17\",\"C11\"]", "C11");
    check_session("qoj", "[\"C11\",\"c\"]", "c");
    check_session("local", "[\"c\"]", NULL);
    check_session("hydro", "[\"cpp17\"]", NULL);
    check_session("vjudge", "[]", NULL);

    char scratch[] = "/tmp/cr-harness-unit-XXXXXX";
    assert(mkdtemp(scratch) && chdir(scratch) == 0);
    check_sample_pairs();
    check_tmpdir();
    assert(chdir("/") == 0 && rmdir(scratch) == 0);

    Buffer data = {0};
    assert(extract_json_string("{\"nested\":{\"verdict\":\"AC\"},\"verdict\":\"\"}",
                               "verdict", &data) == 0 && data.length == 0);
    buffer_free(&data);
    return 0;
}
