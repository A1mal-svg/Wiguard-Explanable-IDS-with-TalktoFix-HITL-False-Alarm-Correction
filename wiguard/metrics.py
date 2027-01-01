"""Scores used everywhere (balanced accuracy is the main one: 0.5 = random guessing)."""
import numpy as np
from sklearn.metrics import balanced_accuracy_score, matthews_corrcoef, precision_score, recall_score


def score(y_true, prob, threshold=0.5):
    y_true = np.asarray(y_true)
    pred = (np.asarray(prob) >= threshold).astype(int)
    normal = y_true == 0
    return {
        'balanced_acc': float(balanced_accuracy_score(y_true, pred)),
        'attacks_caught': float(recall_score(y_true, pred, zero_division=0)),
        'false_alarm_rate': float(((pred == 1) & normal).sum() / max(normal.sum(), 1)),
        'precision': float(precision_score(y_true, pred, zero_division=0)),
        'mcc': float(matthews_corrcoef(y_true, pred)),
    }


def per_attack(types, y_true, pred):
    """Detection rate for each attack type (normal rows left out)."""
    import pandas as pd
    att = np.asarray(y_true) == 1
    d = pd.DataFrame({'attack': np.asarray(types)[att], 'caught': np.asarray(pred)[att]})
    out = d.groupby('attack')['caught'].agg(total='size', caught='sum').reset_index()
    out['rate'] = out['caught'] / out['total']
    return out
