# Message model — experiments

Same split for every row: train 44604, val 9558, test 9559 messages. Winner chosen by **validation F1** among our own models; test set only reported.

|   # | approach                   | what_changed                         |   val_f1 |   test_acc |   test_precision |   test_recall |   test_f1 |   test_auc |   test_false_alarm |   train_sec | selected   |
|----:|:---------------------------|:-------------------------------------|---------:|-----------:|-----------------:|--------------:|----------:|-----------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline    | -                                    |   0      |     0.5379 |           0      |        0      |    0      |     0.5    |             0      |         0   |            |
|   2 | Keyword rules              | hand-written spam words              |   0.6416 |     0.7437 |           0.8167 |        0.5741 |    0.6743 |     0.734  |             0.1107 |         0   |            |
|   3 | Naive Bayes (own)          | word counts                          |   0.9485 |     0.951  |           0.9578 |        0.9353 |    0.9464 |     0.9822 |             0.0354 |         0   |            |
|   4 | Naive Bayes (own)          | + char n-grams                       |   0.9494 |     0.9557 |           0.9543 |        0.9497 |    0.952  |     0.9726 |             0.0391 |         0.1 |            |
|   5 | Logistic regression (own)  | word tf-idf                          |   0.9622 |     0.9688 |           0.9827 |        0.9493 |    0.9657 |     0.9963 |             0.0144 |         1.7 |            |
|   6 | Logistic regression (own)  | + char n-grams                       |   0.973  |     0.9764 |           0.981  |        0.9676 |    0.9742 |     0.9969 |             0.0161 |         2   |            |
|   7 | Logistic regression (own)  | + char n-grams + handcrafted         |   0.9774 |     0.9786 |           0.9824 |        0.971  |    0.9767 |     0.9971 |             0.015  |         2   |            |
|   8 | Logistic regression (own)  | same as 7, no class weights          |   0.9762 |     0.9778 |           0.9839 |        0.9679 |    0.9758 |     0.9971 |             0.0136 |         2   |            |
|   9 | Neural net MLP (own)       | 1 hidden layer (64), dropout .3      |   0.9791 |     0.9798 |           0.9815 |        0.9746 |    0.9781 |     0.9976 |             0.0158 |        36.9 |            |
|  10 | Neural net MLP (own)       | 2 hidden layers (128,32), dropout .5 |   0.9811 |     0.9809 |           0.9807 |        0.9778 |    0.9793 |     0.9978 |             0.0165 |       112.9 | ✔          |
|  11 | Neural net MLP (own)       | 1 hidden (64), lr 3e-3, no dropout   |   0.9774 |     0.9801 |           0.9824 |        0.9744 |    0.9784 |     0.9977 |             0.015  |        37   |            |
|  12 | Logistic regression (own)  | DATA: trained on SMS only            |   0.6796 |     0.7658 |           0.8153 |        0.6375 |    0.7155 |     0.7699 |             0.1241 |         0.1 |            |
|  14 | Logistic regression (own)  | DATA: English sources only           |   0.8073 |     0.7825 |           0.6882 |        0.9676 |    0.8044 |     0.9535 |             0.3765 |         1   |            |
|  15 | Logistic regression (own)  | DATA: without smishing + Uzbek files |   0.8879 |     0.9228 |           0.9842 |        0.8465 |    0.9102 |     0.985  |             0.0117 |         1.4 |            |
|  13 | sklearn LogisticRegression | REFERENCE ONLY (library)             |   0.9764 |     0.9766 |           0.9785 |        0.9706 |    0.9745 |     0.9966 |             0.0183 |         5.1 |            |

**Selected:** #10 Neural net MLP (own) — 2 hidden layers (128,32), dropout .5. Decision threshold tuned on validation: **0.47**.

Final test metrics at that threshold:

```
{
 "accuracy": 0.9809,
 "precision": 0.9803,
 "recall": 0.9783,
 "f1": 0.9793,
 "roc_auc": 0.9978,
 "fpr": 0.0169,
 "tp": 4321,
 "tn": 5055,
 "fp": 87,
 "fn": 96
}
```

Per-source test metrics:

```
{
 "telegram_hf": {
  "accuracy": 0.9635,
  "precision": 0.9247,
  "recall": 0.9565,
  "f1": 0.9403,
  "roc_auc": 0.991,
  "fpr": 0.0335,
  "tp": 835,
  "tn": 1961,
  "fp": 68,
  "fn": 38
 },
 "uci_sms": {
  "accuracy": 0.9765,
  "precision": 0.8971,
  "recall": 0.9839,
  "f1": 0.9385,
  "roc_auc": 0.9975,
  "fpr": 0.0251,
  "tp": 61,
  "tn": 272,
  "fp": 7,
  "fn": 1
 },
 "telegram_ru": {
  "accuracy": 0.9921,
  "precision": 0.9887,
  "recall": 0.9857,
  "f1": 0.9872,
  "roc_auc": 0.9994,
  "fpr": 0.005,
  "tp": 964,
  "tn": 2183,
  "fp": 11,
  "fn": 14
 },
 "uzbek_reviews_ham": {
  "accuracy": 0.9984,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "roc_auc": NaN,
  "fpr": 0.0016,
  "tp": 0,
  "tn": 639,
  "fp": 1,
  "fn": 0
 },
 "smishing_imc25": {
  "accuracy": 0.9816,
  "precision": 1.0,
  "recall": 0.9816,
  "f1": 0.9907,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 2237,
  "tn": 0,
  "fp": 0,
  "fn": 42
 },
 "sms_chua": {
  "accuracy": 0.9836,
  "precision": 1.0,
  "recall": 0.9836,
  "f1": 0.9917,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 60,
  "tn": 0,
  "fp": 0,
  "fn": 1
 },
 "uz_synthetic": {
  "accuracy": 1.0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "roc_auc": NaN,
  "fpr": 0.0,
  "tp": 164,
  "tn": 0,
  "fp": 0,
  "fn": 0
 }
}
```
