from modules.signatures.windows.js_log import JsDownloadExecute, JsEvalLargeCode, JsSpawnsProcess


def _results(*events):
    return {"js_log": {"events": list(events)}}


def test_no_js_log():
    for cls in (JsSpawnsProcess, JsDownloadExecute, JsEvalLargeCode):
        assert cls({}).run() is False


def test_spawns_process():
    sig = JsSpawnsProcess(
        _results({"pid": 4, "event": "process_spawn", "api": "spawn", "command": "cmd", "args": ["/c", "whoami"]})
    )
    assert sig.run() is True
    assert sig.data == [{"pid": 4, "api": "spawn", "command": "cmd /c whoami"}]


def test_download_then_execute_needs_all_three_steps_in_one_process():
    events = [
        {"pid": 1, "event": "http_response", "status": 200},
        {"pid": 1, "event": "file_write", "path": r"C:\Users\a\AppData\Local\Temp\Stage2.EXE"},
        {"pid": 2, "event": "process_spawn", "command": r"C:\Users\a\AppData\Local\Temp\stage2.exe", "args": []},
        {"pid": 1, "event": "process_spawn", "command": "cmd", "args": ["/c", "start", "stage2.exe"]},
    ]
    sig = JsDownloadExecute(_results(*events))
    assert sig.run() is True
    assert sig.data == [{"pid": 1, "file": r"C:\Users\a\AppData\Local\Temp\Stage2.EXE", "command": "cmd /c start stage2.exe"}]

    # Written before anything was received: no match.
    assert JsDownloadExecute(_results(events[1], events[0], events[3])).run() is False


def test_eval_large_code_and_hostile_fields():
    big = {"pid": 3, "event": "eval", "body": {"text": "x" * 4096, "truncated": True}}
    small = {"pid": 3, "event": "eval", "body": {"text": "1+1", "truncated": False}}
    sig = JsEvalLargeCode(_results(small, big))
    assert sig.run() is True
    assert sig.data == [{"pid": 3, "code": "x" * 256}]

    hostile = _results(
        {"pid": {"a": 1}, "event": "file_write", "path": None}, {"event": "process_spawn", "args": "notalist"}, "junk"
    )
    for cls in (JsSpawnsProcess, JsDownloadExecute, JsEvalLargeCode):
        cls(hostile).run()


def test_signatures_see_last_events_of_a_cut_log():
    results = {
        "js_log": {
            "events": [{"pid": 1, "event": "http_response", "status": 200}, {"pid": 1, "event": "file_write", "path": "a.exe"}],
            "last_events": [{"pid": 1, "event": "process_spawn", "command": "a.exe", "args": []}],
        }
    }
    assert JsDownloadExecute(results).run() is True
    assert JsSpawnsProcess(results).run() is True
