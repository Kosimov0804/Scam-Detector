# URL model — experiments

train 6496, val 1161, test 3772 (2021 dataset) + live set collected by us: 600 URLs (half A may be used for training in #9, half B = 326 is ONLY used for evaluation).

|   # | approach                  | what_changed                      |   val_f1 |   test_f1 |   test_precision |   test_recall |   test_auc |   live_f1 |   live_recall |   live_false_alarm |   train_sec | selected   |
|----:|:--------------------------|:----------------------------------|---------:|----------:|-----------------:|--------------:|-----------:|----------:|--------------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline   | -                                 |   0      |    0      |           0      |        0      |     0.5    |    0      |        0      |             0      |         0   |            |
|   2 | Red-flag rules            | >=2 lexical red flags             |   0.4353 |    0.4519 |           0.8725 |        0.3049 |     0.6307 |    0.7864 |        0.703  |             0.087  |         0   |            |
|   3 | Naive Bayes (own)         | char n-grams                      |   0.8893 |    0.8944 |           0.8932 |        0.8955 |     0.9647 |    0.7076 |        0.7333 |             0.3478 |         0   |            |
|   4 | Logistic regression (own) | 25 lexical features only          |   0.7643 |    0.7831 |           0.7922 |        0.7741 |     0.8634 |    0.7584 |        0.8848 |             0.4596 |         0.1 |            |
|   5 | Logistic regression (own) | char n-grams only                 |   0.9178 |    0.9179 |           0.9289 |        0.9072 |     0.9765 |    0.7794 |        0.8242 |             0.2981 |         0.1 |            |
|   6 | Logistic regression (own) | char n-grams + lexical            |   0.9188 |    0.9286 |           0.9511 |        0.9072 |     0.9813 |    0.8329 |        0.8909 |             0.2547 |         0.1 |            |
|   7 | Neural net MLP (own)      | char+lexical, hidden 64           |   0.926  |    0.9331 |           0.9422 |        0.9242 |     0.9837 |    0.8347 |        0.903  |             0.2671 |         6.4 |            |
|   8 | Neural net MLP (own)      | char+lexical, hidden (128,32)     |   0.9362 |    0.9368 |           0.9469 |        0.9268 |     0.9837 |    0.8242 |        0.9091 |             0.3043 |        10.9 |            |
|   9 | Neural net MLP (own)      | DATA: + live URLs collected today |   0.9315 |    0.9364 |           0.9483 |        0.9247 |     0.9838 |    0.9474 |        0.9273 |             0.0311 |        10.5 | ✔          |

**Selected:** #9 Neural net MLP (own) — DATA: + live URLs collected today, threshold 0.41.

```
{
 "test": {
  "accuracy": 0.9353,
  "precision": 0.9386,
  "recall": 0.9316,
  "f1": 0.9351,
  "roc_auc": 0.9838,
  "fpr": 0.061,
  "tp": 1757,
  "tn": 1771,
  "fp": 115,
  "fn": 129
 },
 "live": {
  "accuracy": 0.9417,
  "precision": 0.9563,
  "recall": 0.9273,
  "f1": 0.9415,
  "roc_auc": 0.9849,
  "fpr": 0.0435,
  "tp": 153,
  "tn": 154,
  "fp": 7,
  "fn": 12
 }
}
```
