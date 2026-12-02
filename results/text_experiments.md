# Message model — experiments

Same split for every row: train 51171, val 10697, test 10671 messages. Winner chosen by **validation F1** among our own models; test set only reported.

|   # | approach                   | what_changed                             |   val_f1 |   test_acc |   test_precision |   test_recall |   test_f1 |   test_auc |   test_false_alarm |   train_sec | selected   |
|----:|:---------------------------|:-----------------------------------------|---------:|-----------:|-----------------:|--------------:|----------:|-----------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline    | -                                        |   0      |     0.591  |           0      |        0      |    0      |     0.5    |             0      |         0   |            |
|   2 | Keyword rules              | hand-written spam words                  |   0.6383 |     0.7828 |           0.8239 |        0.5962 |    0.6918 |     0.7574 |             0.0882 |         0   |            |
|   3 | Naive Bayes (own)          | word counts                              |   0.9345 |     0.9536 |           0.9581 |        0.9271 |    0.9424 |     0.9772 |             0.0281 |         0   |            |
|   4 | Naive Bayes (own)          | + char n-grams                           |   0.9119 |     0.945  |           0.9186 |        0.9496 |    0.9339 |     0.9664 |             0.0582 |         0.1 |            |
|   5 | Logistic regression (own)  | word tf-idf                              |   0.9584 |     0.9729 |           0.9811 |        0.9521 |    0.9664 |     0.9958 |             0.0127 |         2.4 |            |
|   6 | Logistic regression (own)  | + char n-grams                           |   0.9682 |     0.9744 |           0.9745 |        0.9626 |    0.9685 |     0.9965 |             0.0174 |         2.7 |            |
|   7 | Logistic regression (own)  | + char n-grams + handcrafted             |   0.9695 |     0.9769 |           0.9766 |        0.9665 |    0.9716 |     0.997  |             0.016  |         2.4 |            |
|   8 | Logistic regression (own)  | same as 7, no class weights              |   0.968  |     0.9768 |           0.9804 |        0.9624 |    0.9713 |     0.997  |             0.0133 |         2.4 |            |
|   9 | Neural net MLP (own)       | 1 hidden layer (64), dropout .3          |   0.9743 |     0.9787 |           0.9769 |        0.9709 |    0.9739 |     0.9971 |             0.0159 |        49.5 |            |
|  10 | Neural net MLP (own)       | 2 hidden layers (128,32), dropout .5     |   0.9749 |     0.9786 |           0.9783 |        0.9693 |    0.9738 |     0.9971 |             0.0149 |       128.9 | ✔          |
|  11 | Neural net MLP (own)       | 1 hidden (64), lr 3e-3, no dropout       |   0.9716 |     0.9764 |           0.9722 |        0.97   |    0.9711 |     0.9973 |             0.0192 |        41.4 |            |
|  12 | Logistic regression (own)  | DATA: trained on SMS only                |   0.6762 |     0.7895 |           0.7992 |        0.6483 |    0.7158 |     0.7944 |             0.1127 |         0.1 |            |
|  14 | Logistic regression (own)  | DATA: English sources only               |   0.8413 |     0.8967 |           0.9739 |        0.7681 |    0.8588 |     0.9516 |             0.0143 |         1.4 |            |
|  15 | Logistic regression (own)  | DATA: without smishing + Uzbek files     |   0.8945 |     0.932  |           0.9735 |        0.857  |    0.9115 |     0.9847 |             0.0162 |         1.6 |            |
|  16 | Logistic regression (own)  | DATA: without normal Uzbek Telegram text |   0.9685 |     0.975  |           0.9702 |        0.9686 |    0.9694 |     0.9961 |             0.0206 |         1.7 |            |
|  13 | sklearn LogisticRegression | REFERENCE ONLY (library)                 |   0.968  |     0.9755 |           0.9759 |        0.964  |    0.9699 |     0.9966 |             0.0165 |         3.8 |            |

**Selected:** #10 Neural net MLP (own) — 2 hidden layers (128,32), dropout .5. Decision threshold: **0.8004** = the lowest threshold that flags at most 1% of normal validation messages (best-F1 threshold would be 0.38: test {"accuracy": 0.978, "precision": 0.9743, "recall": 0.9718, "f1": 0.973, "roc_auc": 0.9971, "fpr": 0.0178, "tp": 4241, "tn": 6195, "fp": 112, "fn": 123}).

Final test metrics at that threshold:

```
{
 "accuracy": 0.9793,
 "precision": 0.9873,
 "recall": 0.9617,
 "f1": 0.9743,
 "roc_auc": 0.9971,
 "fpr": 0.0086,
 "tp": 4197,
 "tn": 6253,
 "fp": 54,
 "fn": 167
}
```

Per-source test metrics:

```
{
 "telegram_hf": {
  "accuracy": 0.963,
  "precision": 0.9352,
  "recall": 0.9293,
  "f1": 0.9322,
  "roc_auc": 0.9916,
  "fpr": 0.0243,
  "tp": 736,
  "tn": 2047,
  "fp": 51,
  "fn": 56
 },
 "uci_sms": {
  "accuracy": 0.9877,
  "precision": 0.9565,
  "recall": 1.0,
  "f1": 0.9778,
  "roc_auc": 0.999,
  "fpr": 0.0169,
  "tp": 44,
  "tn": 116,
  "fp": 2,
  "fn": 0
 },
 "telegram_ru": {
  "accuracy": 0.9961,
  "precision": 0.9989,
  "recall": 0.9876,
  "f1": 0.9932,
  "roc_auc": 0.9991,
  "fpr": 0.0005,
  "tp": 874,
  "tn": 2194,
  "fp": 1,
  "fn": 11
 },
 "uzbek_reviews_ham": {
  "accuracy": 1.0,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 0,
  "tn": 585,
  "fp": 0,
  "fn": 0
 },
 "uz_telegram_blogs": {
  "accuracy": 1.0,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 0,
  "tn": 1028,
  "fp": 0,
  "fn": 0
 },
 "uz_support_dialogs": {
  "accuracy": 1.0,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 0,
  "tn": 281,
  "fp": 0,
  "fn": 0
 },
 "smishing_imc25": {
  "accuracy": 0.9772,
  "precision": 1.0,
  "recall": 0.9772,
  "f1": 0.9885,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 2319,
  "tn": 0,
  "fp": 0,
  "fn": 54
 },
 "sms_chua": {
  "accuracy": 0.9853,
  "precision": 1.0,
  "recall": 0.9853,
  "f1": 0.9926,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 67,
  "tn": 0,
  "fp": 0,
  "fn": 1
 },
 "uz_synthetic": {
  "accuracy": 0.7772,
  "precision": 1.0,
  "recall": 0.7772,
  "f1": 0.8747,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 157,
  "tn": 0,
  "fp": 0,
  "fn": 45
 }
}
```
