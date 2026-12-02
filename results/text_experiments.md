# Message model — experiments

Same split for every row: train 32981, val 7067, test 7067 messages. Winner chosen by **validation F1** among our own models; test set only reported.

|   # | approach                   | what_changed                         |   val_f1 |   test_acc |   test_precision |   test_recall |   test_f1 |   test_auc |   test_false_alarm |   train_sec | selected   |
|----:|:---------------------------|:-------------------------------------|---------:|-----------:|-----------------:|--------------:|----------:|-----------:|-------------------:|------------:|:-----------|
|   1 | Majority class baseline    | -                                    |   0      |     0.7276 |           0      |        0      |    0      |     0.5    |             0      |         0   |            |
|   2 | Keyword rules              | hand-written spam words              |   0.4078 |     0.7357 |           0.5241 |        0.3221 |    0.399  |     0.6074 |             0.1095 |         0   |            |
|   3 | Naive Bayes (own)          | word counts                          |   0.9168 |     0.954  |           0.9202 |        0.9101 |    0.9151 |     0.9732 |             0.0296 |         0   |            |
|   4 | Naive Bayes (own)          | + char n-grams                       |   0.9138 |     0.9512 |           0.918  |        0.9013 |    0.9096 |     0.9573 |             0.0301 |         0   |            |
|   5 | Logistic regression (own)  | word tf-idf                          |   0.9586 |     0.9791 |           0.9795 |        0.9429 |    0.9608 |     0.9966 |             0.0074 |         1.2 |            |
|   6 | Logistic regression (own)  | + char n-grams                       |   0.9606 |     0.9817 |           0.9702 |        0.9626 |    0.9664 |     0.9973 |             0.0111 |         1.5 |            |
|   7 | Logistic regression (own)  | + char n-grams + handcrafted         |   0.97   |     0.9854 |           0.976  |        0.9704 |    0.9732 |     0.9974 |             0.0089 |         1.6 |            |
|   8 | Logistic regression (own)  | same as 7, no class weights          |   0.9674 |     0.982  |           0.9854 |        0.9481 |    0.9664 |     0.9974 |             0.0053 |         1.5 |            |
|   9 | Neural net MLP (own)       | 1 hidden layer (64), dropout .3      |   0.9723 |     0.9861 |           0.9795 |        0.9694 |    0.9744 |     0.9981 |             0.0076 |        34   | ✔          |
|  10 | Neural net MLP (own)       | 2 hidden layers (128,32), dropout .5 |   0.969  |     0.9851 |           0.9691 |        0.9766 |    0.9728 |     0.9978 |             0.0117 |        55   |            |
|  11 | Neural net MLP (own)       | 1 hidden (64), lr 3e-3, no dropout   |   0.9693 |     0.9857 |           0.975  |        0.9725 |    0.9737 |     0.9981 |             0.0093 |        26.1 |            |
|  12 | Logistic regression (own)  | DATA: trained on SMS only            |   0.3952 |     0.7429 |           0.55   |        0.3086 |    0.3953 |     0.5724 |             0.0945 |         0.1 |            |
|  14 | Logistic regression (own)  | DATA: English sources only           |   0.6366 |     0.6912 |           0.468  |        0.9751 |    0.6324 |     0.9239 |             0.415  |         0.6 |            |
|  13 | sklearn LogisticRegression | REFERENCE ONLY (library)             |   0.9661 |     0.9844 |           0.9734 |        0.9694 |    0.9714 |     0.9966 |             0.0099 |         3.2 |            |

**Selected:** #9 Neural net MLP (own) — 1 hidden layer (64), dropout .3. Decision threshold tuned on validation: **0.46**.

Final test metrics at that threshold:

```
{
 "accuracy": 0.9866,
 "precision": 0.9776,
 "recall": 0.973,
 "f1": 0.9753,
 "roc_auc": 0.9981,
 "fpr": 0.0084,
 "tp": 1873,
 "tn": 5099,
 "fp": 43,
 "fn": 52
}
```

Per-source test metrics:

```
{
 "telegram_hf": {
  "accuracy": 0.9748,
  "precision": 0.958,
  "recall": 0.959,
  "f1": 0.9585,
  "roc_auc": 0.9951,
  "fpr": 0.0183,
  "tp": 866,
  "tn": 2034,
  "fp": 38,
  "fn": 37
 },
 "uci_sms": {
  "accuracy": 1.0,
  "precision": 1.0,
  "recall": 1.0,
  "f1": 1.0,
  "roc_auc": 1.0,
  "fpr": 0.0,
  "tp": 57,
  "tn": 279,
  "fp": 0,
  "fn": 0
 },
 "telegram_ru": {
  "accuracy": 0.994,
  "precision": 0.9958,
  "recall": 0.9845,
  "f1": 0.9901,
  "roc_auc": 0.9993,
  "fpr": 0.0018,
  "tp": 950,
  "tn": 2204,
  "fp": 4,
  "fn": 15
 },
 "uzbek_reviews_ham": {
  "accuracy": 0.9983,
  "precision": 0.0,
  "recall": 0.0,
  "f1": 0.0,
  "roc_auc": NaN,
  "fpr": 0.0017,
  "tp": 0,
  "tn": 582,
  "fp": 1,
  "fn": 0
 }
}
```
