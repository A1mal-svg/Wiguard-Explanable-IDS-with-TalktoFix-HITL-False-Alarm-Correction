"""Builds, trains, loads and explains models listed in settings/models.yaml."""
import os
import importlib
import warnings

import numpy as np
import pandas as pd
import joblib

from . import settings

warnings.filterwarnings('ignore')


# ------------------------------------------------------------------ building
def build(spec, branch, data):
    """Create a model from its settings block. Returns None if its library is missing."""
    mod = settings.import_or_install(spec['library'], spec.get('install_name'))
    if mod is None:
        print(f"   ⚠️ Skipping {spec['name']}: library '{spec['library']}' is not available.")
        return None
    cls = getattr(mod, spec['class'])
    kw = dict(spec.get(f'{branch}_settings') or spec.get('settings') or {})
    if spec['class'] in ('XGBClassifier',) and 'scale_pos_weight' not in kw:
        kw['scale_pos_weight'] = float((data.y_train == 0).sum() / max(data.y_train.sum(), 1))
    if spec['class'] == 'ExplainableBoostingClassifier' and data.categorical:
        kw['feature_types'] = ['nominal' if f in data.categorical else 'auto' for f in data.features]
    try:
        return cls(**kw)
    except TypeError:                    # e.g. older library versions without random_state
        kw.pop('random_state', None)
        return cls(**kw)


def balanced_weights(y):
    y = np.asarray(y)
    return np.where(y == 1, 0.5 / y.mean(), 0.5 / (1 - y.mean()))


def fit(model, spec, branch, data):
    X, y = data.X_train[data.features], data.y_train
    cap = (spec.get('max_train_rows') or {}).get(branch)
    if cap and len(X) > cap:
        if data.train_groups is not None:
            idx = data.train_groups.groupby(list(data.train_groups.columns)).sample(
                frac=cap / len(X), random_state=42).index.values
        else:
            idx = np.random.default_rng(42).choice(len(X), cap, replace=False)
        w_all = balanced_weights(y)
        X, y, w = X.iloc[idx], y[idx], w_all[idx]
        print(f"      (trained on {len(X):,} of the training rows - this model is slow)")
    else:
        w = balanced_weights(y)
    use_w = spec.get('fit_with_balanced_weights')
    if spec['class'] == 'FIGSClassifier':
        model.fit(X.values, y, feature_names=list(X.columns), **({'sample_weight': w} if use_w else {}))
    elif use_w:
        model.fit(X, y, sample_weight=w)
    else:
        model.fit(X, y)
    return model


# ------------------------------------------------------------------ using
def attack_probability(model, X):
    Xv = X.values if type(model).__name__ == 'FIGSClassifier' else X
    if hasattr(model, 'predict_proba'):
        return np.asarray(model.predict_proba(Xv))[:, 1]
    return np.asarray(model.predict(Xv)).astype(float)


def is_ebm(model):
    return hasattr(model, 'eval_terms') and hasattr(model, 'term_names_')


def load(path_in_settings):
    p = settings.path(path_in_settings)
    if not os.path.exists(p):
        return None
    return joblib.load(p)


def explain(model, X_row):
    """Reasons for ONE row (DataFrame with one row).
    Returns (list of (reason, contribution) strongest first, how it was explained)."""
    if is_ebm(model):
        contrib = model.eval_terms(X_row)[0]
        terms = sorted(zip(model.term_names_, contrib), key=lambda kv: -kv[1])
        return [(t, float(v)) for t, v in terms], "EBM (exact, built in)"
    shap = settings.import_or_install('shap', quiet=True)
    if shap is not None:
        try:
            vals = np.asarray(shap.TreeExplainer(model)(X_row).values)
            vals = vals[..., 1] if vals.ndim == 3 else vals
            terms = sorted(zip(X_row.columns, vals[0]), key=lambda kv: -kv[1])
            return [(t, float(v)) for t, v in terms], "SHAP (approximation for a black-box)"
        except Exception:
            pass
    if hasattr(model, 'feature_importances_'):
        terms = sorted(zip(X_row.columns, model.feature_importances_), key=lambda kv: -kv[1])
        return [(t, float(v)) for t, v in terms], "overall feature importance (no per-alert explanation)"
    return [], "not available"


def drivers(terms, n=3):
    """Single features that pushed towards ATTACK, strongest first (used by SOAR)."""
    return [t for t, v in terms if v > 1e-3 and ' & ' not in t][:n]


def specs_for(branch):
    return [m for m in settings.models() if m.get('use') and branch in m.get('branches', [branch])]
