# Machine learning

## What the model looks at

Events are grouped by source address and time window (60 minutes by default). Each group becomes one row:

| Feature | Meaning |
|---|---|
| `event_count`, `peak_per_minute` | Volume and burstiness |
| `auth_attempts`, `failed_logins`, `auth_failure_ratio` | Login behaviour |
| `distinct_usernames` | Accounts used from the address |
| `addresses_per_user` | Most addresses used by one of those accounts in the window |
| `distinct_paths`, `error_ratio` | Web behaviour |
| `blocked_connections`, `distinct_ports` | Firewall behaviour |
| `megabytes`, `mean_session_minutes` | Transfer and session length, when logged |

Events without a source address cannot be attributed and are left out.

## Pipeline

1. Counts are log-transformed and all features standardized.
2. Rows are sorted by time. The oldest 80 % train the model; the newest 20 % are held out.
3. An **Isolation Forest** is trained. Its score runs from 0 to 1, higher meaning more unusual.
4. The threshold is the score exceeded by the chosen share of training windows (2 % by default). Administrators can change it later.
5. **LOF** is trained on the same data as a second opinion. **DBSCAN** is run once for comparison, since it cannot score new data.
6. Flagged windows become findings. Neighbouring windows of one address are merged.

Anomaly findings are never rated above *medium*, and reach it only when LOF agrees. The listed reasons are the features furthest from the training median. They describe the window; they do not prove a cause.

Windows inside findings that analysts confirmed as malicious are left out of later training by default.

## Evaluation inside the application

Imported logs have no labels, so accuracy cannot be computed directly. The application shows the flagged share in training and holdout data, the overlap with LOF and DBSCAN, and the precision according to analyst reviews. Recall is unknown, because nobody reviews what was not flagged.

## Benchmarks

Both benchmarks write to `backend/ml_reports`, which the application displays.

### Anomaly detectors on synthetic logs

Ten generated log sets, with 60 injected windows among 12,089 test windows. The training period contains no injected activity.

| Model | Precision | Recall | ROC AUC | Average precision |
|---|---|---|---|---|
| Isolation Forest | 0.195 | 0.917 | 0.995 | 0.724 |
| Local Outlier Factor | 0.201 | 1.000 | 0.991 | 0.373 |

At the default threshold about four of five flagged windows are harmless. That is expected: the threshold flags about 2 % of windows, while only 0.5 % are injected. The ranking is much better than the precision suggests, so reviewing the highest scores first works well. The data is synthetic; expect lower figures on real logs.

### Supervised classifiers on NSL-KDD

Official `KDDTrain+` and `KDDTest+` split, normal against attack.

| Model | F1 on validation | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| Logistic regression | 0.970 | 0.917 | 0.624 | 0.743 | 0.798 |
| Random forest | 0.999 | 0.968 | 0.623 | 0.758 | 0.957 |
| Gradient boosting | 0.999 | 0.969 | 0.658 | 0.784 | 0.963 |

A random validation split looks nearly perfect. The official test set, with 17 attack types missing from training, shows how poorly that carries over to new attacks. This gap is the main result of the experiment.

These classifiers are **not** used by the application. NSL-KDD describes network connections from 1998, with features that Sentinel's logs do not contain.

## Reproduce

```bash
cd backend
python -m scripts.benchmark_unsupervised
python -m scripts.benchmark_supervised     # downloads about 22 MB and checks SHA-256
python -m scripts.generate_samples --end 2026-12-20T18:00:00   # recreates ../samples exactly
```

Seeds are fixed. Results can differ slightly between scikit-learn versions; `requirements.txt` pins the one used here.
