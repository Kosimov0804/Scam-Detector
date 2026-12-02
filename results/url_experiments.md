# URL model — experiments

train 6496, val 1161, test 3772 (2021 dataset) + live set collected by us: 600 URLs (half A may be used for training in #9, half B = 326 is ONLY used for evaluation).

|   # | approach                  | what_changed                      |   val_f1 |   test_f1 |   test_precision |   test_recall |   test_auc |   live_f1 |   live_recall |   live_false_alarm |   train_sec | selected   |
|----:|:--------------------------|:----------------------------------|---------:|----------:|-----------------:|--------------:|-----------:|----------:|--------------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline   | -                                 |   0      |    0      |           0      |        0      |     0.5    |    0      |        0      |             0      |         0   |            |
|   2 | Red-flag rules            | >=2 lexical red flags             |   0.4353 |    0.4519 |           0.8725 |        0.3049 |     0.6307 |    0.8146 |        0.7455 |             0.087  |         0   |            |
|   3 | Naive Bayes (own)         | char n-grams                      |   0.8893 |    0.8944 |           0.8932 |        0.8955 |     0.9647 |    0.7188 |        0.7515 |             0.3478 |         0   |            |
|   4 | Logistic regression (own) | 25 lexical features only          |   0.7643 |    0.7831 |           0.7922 |        0.7741 |     0.8634 |    0.7712 |        0.9091 |             0.4596 |         0.1 |            |
|   5 | Logistic regression (own) | char n-grams only                 |   0.9178 |    0.9179 |           0.9289 |        0.9072 |     0.9765 |    0.7898 |        0.8424 |             0.2981 |         0.1 |            |
|   6 | Logistic regression (own) | char n-grams + lexical            |   0.9188 |    0.9286 |           0.9511 |        0.9072 |     0.9813 |    0.8329 |        0.8909 |             0.2547 |         0.1 |            |
|   7 | Neural net MLP (own)      | char+lexical, hidden 64           |   0.926  |    0.9331 |           0.9422 |        0.9242 |     0.9837 |    0.8444 |        0.9212 |             0.2671 |         6.4 |            |
|   8 | Neural net MLP (own)      | char+lexical, hidden (128,32)     |   0.9362 |    0.9368 |           0.9469 |        0.9268 |     0.9837 |    0.837  |        0.9333 |             0.3043 |        10.6 |            |
|   9 | Neural net MLP (own)      | DATA: + live URLs collected today |   0.9341 |    0.9382 |           0.951  |        0.9258 |     0.9839 |    0.9512 |        0.9455 |             0.0435 |        11.5 | ✔          |

**Selected:** #9 Neural net MLP (own) — DATA: + live URLs collected today, threshold 0.49.

```
{
 "test": {
  "accuracy": 0.9398,
  "precision": 0.9506,
  "recall": 0.9279,
  "f1": 0.9391,
  "roc_auc": 0.9839,
  "fpr": 0.0483,
  "tp": 1750,
  "tn": 1795,
  "fp": 91,
  "fn": 136
 },
 "live": {
  "accuracy": 0.9509,
  "precision": 0.9571,
  "recall": 0.9455,
  "f1": 0.9512,
  "roc_auc": 0.9871,
  "fpr": 0.0435,
  "tp": 156,
  "tn": 154,
  "fp": 7,
  "fn": 9
 }
}
```
