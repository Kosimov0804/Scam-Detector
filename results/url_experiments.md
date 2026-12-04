# URL model — experiments

train 7984, val 1455, test 4126 (2021 dataset) + live set collected by us: 600 URLs (half A may be used for training in #9, half B = 326 is ONLY used for evaluation).

|   # | approach                  | what_changed                      |   val_f1 |   test_f1 |   test_precision |   test_recall |   test_auc |   live_f1 |   live_recall |   live_false_alarm |   train_sec | selected   |
|----:|:--------------------------|:----------------------------------|---------:|----------:|-----------------:|--------------:|-----------:|----------:|--------------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline   | -                                 |   0      |    0      |           0      |        0      |     0.5    |    0      |        0      |             0      |         0   |            |
|   2 | Red-flag rules            | >=2 lexical red flags             |   0.4337 |    0.4519 |           0.8725 |        0.3049 |     0.6341 |    0.7864 |        0.703  |             0.087  |         0   |            |
|   3 | Naive Bayes (own)         | char n-grams                      |   0.8999 |    0.8912 |           0.86   |        0.9247 |     0.9706 |    0.7989 |        0.8788 |             0.3292 |         0   |            |
|   4 | Logistic regression (own) | 25 lexical features only          |   0.7392 |    0.7564 |           0.7578 |        0.755  |     0.8595 |    0.8329 |        0.8909 |             0.2547 |         0.1 |            |
|   5 | Logistic regression (own) | char n-grams only                 |   0.9198 |    0.9198 |           0.924  |        0.9157 |     0.9802 |    0.7849 |        0.8182 |             0.2733 |         0.1 |            |
|   6 | Logistic regression (own) | char n-grams + lexical            |   0.9209 |    0.9232 |           0.9357 |        0.9109 |     0.983  |    0.8352 |        0.8909 |             0.2484 |         0.1 |            |
|   7 | Neural net MLP (own)      | char+lexical, hidden 64           |   0.9279 |    0.9327 |           0.9397 |        0.9258 |     0.9858 |    0.8347 |        0.903  |             0.2671 |         6.8 |            |
|   8 | Neural net MLP (own)      | char+lexical, hidden (128,32)     |   0.9362 |    0.9355 |           0.9405 |        0.9305 |     0.9861 |    0.8229 |        0.9152 |             0.3168 |         9.4 |            |
|   9 | Neural net MLP (own)      | DATA: + live URLs collected today |   0.93   |    0.9393 |           0.9516 |        0.9274 |     0.9863 |    0.9444 |        0.9273 |             0.0373 |        10.8 | ✔          |
|  10 | Neural net MLP (own)      | DATA: without real Uzbek websites |   0.8922 |    0.9192 |           0.9127 |        0.9258 |     0.9791 |    0.9444 |        0.9273 |             0.0373 |        10.5 |            |

**Selected:** #9 Neural net MLP (own) — DATA: + live URLs collected today, threshold 0.41. Rule: best architecture by validation F1, deployed retrained on the live URLs (phishing drifts daily) unless that costs > 2 % validation F1.

```
{
 "test": {
  "accuracy": 0.9435,
  "precision": 0.9427,
  "recall": 0.9332,
  "f1": 0.9379,
  "roc_auc": 0.9863,
  "fpr": 0.0478,
  "tp": 1760,
  "tn": 2133,
  "fp": 107,
  "fn": 126,
  "uz_false_alarm_selected": 0.0,
  "uz_false_alarm_without_uz": 0.226
 },
 "live": {
  "accuracy": 0.9479,
  "precision": 0.9625,
  "recall": 0.9333,
  "f1": 0.9477,
  "roc_auc": 0.9874,
  "fpr": 0.0373,
  "tp": 154,
  "tn": 155,
  "fp": 6,
  "fn": 11
 }
}
```
