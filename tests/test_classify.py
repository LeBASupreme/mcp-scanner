from list_tools import classify_batch


def test_classify_batch_dedupes_and_calls_once():
    seen = []

    def stub(texts):
        seen.append(list(texts))
        return [{"label": "SAFE", "score": 1.0} for _ in texts]

    verdicts = classify_batch(["same", "same", "other", ""], stub)
    assert seen == [["same", "other"]]
    assert verdicts["same"]["label"] == "SAFE"
    assert "" not in verdicts
