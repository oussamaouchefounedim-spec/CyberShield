"""Shared metrics and numerical ONNX checks for training."""

def metrics(y, scores, t):
    pred = scores >= t
    tp = int(sum(pred & (y == 1)))
    fp = int(sum(pred & (y == 0)))
    fn = int(sum(~pred & (y == 1)))
    tn = int(sum(~pred & (y == 0)))
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
    }


def predict(raw, x):
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.log_severity_level = 3
    sess = ort.InferenceSession(raw, opts, providers=["CPUExecutionProvider"])
    return sess.run(None, {"features": x})[1][:, 1]
