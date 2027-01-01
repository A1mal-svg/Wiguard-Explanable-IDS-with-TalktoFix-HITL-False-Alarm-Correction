# WiGuard research results

Figures below are the reported thesis results, not newly rerun benchmarks. Full datasets, raw recordings, private location models and individual device results are not included.

## Wired — CIC UNSW-NB15

| Model | Balanced accuracy | Precision | Recall | F1 | MCC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| EBM | 0.952 | 0.686 | 0.999 | 0.813 | 0.788 | 0.879 |
| Random Forest | 0.949 | 0.675 | 0.997 | 0.805 | 0.779 | 0.808 |
| XGBoost | 0.949 | 0.674 | 0.997 | 0.805 | 0.778 | 0.848 |
| FIGS | 0.942 | 0.662 | 0.986 | 0.793 | 0.763 | 0.675 |
| Decision Tree | 0.937 | 0.656 | 0.980 | 0.786 | 0.755 | 0.692 |
| Logistic Regression | 0.935 | 0.659 | 0.974 | 0.786 | 0.754 | 0.730 |

Training was performed on first-day flows and evaluation on later-day flows. Historical logistic regression results are included for comparison; that model is not enabled in the current menu configuration.

## Wireless research — AWID3

| Model | Balanced accuracy | Recall | False-positive rate | Precision | MCC |
|---|---:|---:|---:|---:|---:|
| XGBoost | 0.870 | 77.8% | 3.8% | 94.5% | 0.761 |
| EBM | 0.866 | 78.1% | 5.0% | 92.9% | 0.749 |
| Random Forest | 0.837 | 80.8% | 13.3% | 83.6% | 0.676 |
| FIGS | 0.832 | 72.9% | 6.5% | 90.4% | 0.686 |
| Decision Tree | 0.803 | 80.8% | 20.1% | 77.2% | 0.605 |

The historical research configuration reports 43 features, while the included saved research feature list has 41; the exact historical artifact used for these metrics has not been independently reconciled. The deployed recording-compatible feature list contains 25 features.

The research experiments reported deauthentication recall improving from 67.8% to 100% and balanced accuracy from 84.1% to 86.6% after removing misleading duration fields.

## Recording-compatible wireless EBM (25 features)

| Metric | All frames | Management and control frames |
|---|---:|---:|
| Held-out frames | 198,594 | 105,073 |
| Attack frames | 127,925 | 60,587 |
| Recall | 64.1% | 90.3% |
| False-positive rate | 10.9% | 1.2% |
| Balanced accuracy | 0.766 | 0.945 |
| Precision | 0.914 | 0.990 |
| F1 | 0.753 | 0.944 |
| MCC | 0.512 | 0.881 |

The higher scores refer to the inspected management/control-frame subset, not all wireless traffic. The deployed model does not inspect encrypted payloads; malware and KRACK detection remained weak.

## Adaptation to local networks

False-positive rates on separate normal recordings before and after Learn a Place:

| Evaluation | Before | After |
|---|---:|---:|
| Home (329 normal flows) | 79.9% | 2.4% |
| University (318 normal flows) | 82.1% | 6.3% |

Attack recall on the held-out wired benchmark remained approximately 99.6–99.7% after location-specific adaptation. The raw test recordings and adapted models are not published. The reported reduction does not constitute a post-adaptation precision measurement.
