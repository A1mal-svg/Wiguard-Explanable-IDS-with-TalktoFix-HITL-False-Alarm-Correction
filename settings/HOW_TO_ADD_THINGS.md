# How to add things to WiGuard (no coding needed)

Open the files below in VS Code, edit, save, then run `C:\Python314\python.exe run.py`.
Lines starting with `#` are notes for humans.

## Add a new MODEL
1. Open `settings/models.yaml`.
2. Copy one block (from `- name:` down to the next `- name:`), paste it at the end.
3. Change `name`, `library`, `class`, `install_name` and `settings`.
4. Menu → 5 (wired) or 6 (wireless). The new model appears in the comparison table and figure.
To switch a model off: `use: no`.

## Add a new DATASET
- **CICFlowMeter-style CSV** (e.g. CIC-IDS2017, CIC-IDS2018): copy `settings/datasets/unsw_nb15.yaml`,
  rename it, change `name`, `file`, `label_column`, `normal_labels`, and the two `cache_` file names.
- **Any other simple CSV table**: copy `settings/datasets/_TEMPLATE_new_dataset.yaml`, remove the `_`
  from the file name, and fill in the blanks.
- Then in `settings/wiguard.yaml` set the branch's `dataset:` to the new file's name (without `.yaml`).
- Menu → 8 shows whether WiGuard sees it.

## Add a new SOAR RULE
1. Open `settings/soar_rules.yaml`.
2. Copy a rule block in the `wired:` or `wireless:` list, place it where it should be checked
   (higher = checked first), change the words it looks for, the message and the action.

## Change which model is the FINAL one
In `settings/wiguard.yaml`, change `final_model:` (and `final_model_features:`) of the branch.
Models trained from the menu are in `models/trained_by_menu/` together with a `_features.pkl` file.

## If something goes wrong
The menu saves the details in `results/last_error.txt`. Paste that file to Claude.
The backup of everything is `WiGuard_backup_2026-11-29.zip`.
