/* Standalone offline checks for the native harness, without a broker or a guest. */
#define main harness_main
#include "cr_agent_harness.c"
#undef main
#include <assert.h>
#include <sys/socket.h>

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
    assert(write_file("sample.in", "", 0) == 0 && write_file("sample.out", "", 0) == 0);
    assert(load_samples(paths, &input, &expected) == paths[1].input);
    ProcessResult run = {0};
    assert(!input.length && !expected.length && sample_matches(&run, &expected));
    run.exit_code = 1;
    assert(!sample_matches(&run, &expected));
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

static void check_problem(void) {
    Buffer problem = {0};
    assert(write_file("attached", "\xff", 1) == 0);
    assert(write_file("flat", "wrong statement", 15) == 0);
    assert(write_file("paper.pdf", "%PDF-", 5) == 0);
    assert(load_problem(&problem, "attached", "flat", "paper.pdf") == 0);
    assert(problem.data && strstr(problem.data, "paper.pdf, 5 bytes") && !strstr(problem.data, "wrong"));
    assert(unlink("attached") == 0);
    assert(load_problem(&problem, "attached", "flat", "paper.pdf") == 0);
    assert(problem.data && !strcmp(problem.data, "wrong statement"));
    assert(unlink("flat") == 0 && unlink("paper.pdf") == 0);
    buffer_free(&problem);
}

static void check_feedback(void) {
    Buffer large = {0}, prompt = {0}, params = {0}, empty = {0};
    Evaluation evaluation = {0};
    assert(buffer_reserve(&large, MAX_OUTPUT_BYTES) == 0);
    memset(large.data, 1, MAX_OUTPUT_BYTES);
    large.length = MAX_OUTPUT_BYTES;
    memcpy(large.data + large.length - 4, "TAIL", 4);
    assert(append_prompt_section(&prompt, &empty) == 0);
    for (int i = 0; i < 3; ++i) assert(append_prompt_section(&prompt, &large) == 0);
    evaluation.local_run.stdout_data = large;
    evaluation.local_run.stderr_data = large;
    assert(build_failure_feedback(&large, &evaluation, &large, &prompt) == 0);
    assert(build_model_params(&prompt, &params) == 0 && params.length + 256 < MAX_BROKER_FRAME);
    assert(params.data && strstr(params.data, "Expected stdout:") && strstr(params.data, "Actual stdout:"));
    assert(strstr(params.data, "Program stderr:") && strstr(params.data, "Previous source:"));
    assert(strstr(params.data, "[truncated]") && strstr(params.data, "TAIL"));
    buffer_reset(&prompt);
    evaluation.compile.exit_code = 1;
    evaluation.compile.stderr_data = large;
    assert(build_failure_feedback(&large, &evaluation, &empty, &prompt) == 0);
    assert(build_model_params(&prompt, &params) == 0 && params.length + 256 < MAX_BROKER_FRAME);
    assert(strstr(params.data, "Compiler stderr:") && strstr(params.data, "TAIL"));
    buffer_free(&large);
    buffer_free(&prompt);
    buffer_free(&params);
}

static void reply(int fd, int seq, const char *op, const char *verdict) {
    Buffer frame = {0};
    assert(buffer_append_format(&frame,
        "{\"v\":1,\"kind\":\"res\",\"req_id\":\"req-%d\",\"seq\":%d,"
        "\"op\":\"%s\",\"ok\":true,\"result\":", seq, seq, op) == 0);
    if (verdict) {
        assert(buffer_append_format(&frame, "{\"submission_id\":\"job\",\"verdict\":\"%s\"}}",
                                    verdict) == 0);
    } else {
        assert(buffer_append_text(&frame, "{\"status\":\"finished\"}}") == 0);
    }
    assert(send_frame(fd, &frame) == 0);
    buffer_free(&frame);
}

/* Preload broker frames. EOF makes an unexpected extra poll fail immediately. */
static void check_settlement(const char *status, JudgeOutcome expected) {
    int fd[2], sequence = 1;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    Session session = {.problem = "A", .language = "C11", .deadline = monotonic_ms() + 10000};
    char code[] = "int main(void){}";
    Buffer source = {.data = code, .length = sizeof(code) - 1};
    reply(fd[1], 1, "judge.submit", "pending");
    if (status) reply(fd[1], 2, "judge.status", status);
    /* Either the budget has expired or it cannot accommodate a second poll. */
    if (expected == JUDGE_PENDING) session.deadline = status ? monotonic_ms() + 2500 : 0;
    if (expected != JUDGE_FAILED) reply(fd[1], status ? 3 : 2, "contest.finish", NULL);
    assert(shutdown(fd[1], SHUT_WR) == 0);
    assert(submit_and_finish(fd[0], &sequence, &session, &source) == expected);
    assert(shutdown(fd[0], SHUT_WR) == 0);
    Buffer request = {0};
    assert(receive_frame(fd[1], &request) == 0 && literal(member(request.data, "op"), "\"judge.submit\""));
    if (status || expected != JUDGE_PENDING) {
        assert(receive_frame(fd[1], &request) == 0 && literal(member(request.data, "op"), "\"judge.status\""));
        assert(literal(member(member(request.data, "params"), "submission_id"), "\"job\""));
    }
    if (expected != JUDGE_FAILED) {
        assert(receive_frame(fd[1], &request) == 0 && literal(member(request.data, "op"), "\"contest.finish\""));
    }
    assert(receive_frame(fd[1], &request) != 0);
    buffer_free(&request);
    close(fd[0]);
    close(fd[1]);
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
    check_problem();
    check_feedback();
    check_settlement("partial", JUDGE_NON_AC);
    check_settlement("wrong_answer", JUDGE_NON_AC);
    check_settlement("AC", JUDGE_ACCEPTED);
    check_settlement("pending", JUDGE_PENDING);
    check_settlement(NULL, JUDGE_PENDING);
    check_settlement("", JUDGE_FAILED);
    check_settlement("unknown_submission", JUDGE_FAILED);
    check_settlement("judge_error", JUDGE_FAILED);
    check_settlement(NULL, JUDGE_FAILED); /* EOF awaiting status */
    check_sample_pairs();
    check_tmpdir();
    assert(chdir("/") == 0 && rmdir(scratch) == 0);

    Buffer data = {0};
    assert(extract_json_string("{\"nested\":{\"verdict\":\"AC\"},\"verdict\":\"\"}",
                               "verdict", &data) == 0 && data.length == 0);
    buffer_free(&data);
    return 0;
}
