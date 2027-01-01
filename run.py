"""
WiGuard - main menu.

How to start (in VS Code's terminal, inside the project folder):
    C:\\Python314\\python.exe run.py

Then type a number and press Enter.
"""
import os
import re
import sys
import glob
import traceback

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

MENU = """
=================================================================
                    🛡️  WiGuard  -  main menu
=================================================================
  1. Quick check of the final models  (fast, no training)
  2. Test a recording  (.pcap / .pcapng from Wireshark)
  3. Learn my network  (teach WiGuard a place, e.g. Home, from NORMAL traffic)
  4. Before/after test  (fair test on a NEW recording)
  5. Train & compare models - wired
  6. Train & compare models - wireless
  7. Glass-box evidence figures
  8. Show what is in the settings
  9. Dataset & model explanation figures  (tables, how models work)
 10. My places  (see saved places / switch place)
 11. My files  (find, fetch & arrange recordings, results, figures)
 12. Talk-to-fix  (fix a false alarm in plain words, see or undo fixes)
  0. Exit
-----------------------------------------------------------------"""


def ask(prompt, options):
    while True:
        a = input(prompt).strip()
        if a in options:
            return a
        print(f"   Please type one of: {', '.join(options)}")


def pick_branch():
    a = ask("   Which part?  1 = wired, 2 = wireless, 3 = both : ", ['1', '2', '3'])
    return {'1': ['wired'], '2': ['wireless'], '3': ['wired', 'wireless']}[a]


def _list_recordings():
    from wiguard import settings
    folders = settings.main().get('recordings_folders', ['.'])
    files = []
    for f in folders:
        for ext in ('*.pcap', '*.pcapng'):
            files += glob.glob(os.path.join(settings.path(f), ext))
    files = sorted(set(files), key=os.path.getmtime, reverse=True)
    if not files:
        print("   ❌ No .pcap / .pcapng files found in the project folder (or recordings/).")
        return []
    print("\n   Recordings found (newest first):")
    for i, f in enumerate(files, 1):
        print(f"     {i}. {os.path.relpath(f, ROOT)}  ({os.path.getsize(f) / 1e6:.1f} MB)")
    return files


def pick_recording():
    files = _list_recordings()
    if not files:
        return None
    a = ask("   Type the number of the recording: ", [str(i) for i in range(1, len(files) + 1)])
    return files[int(a) - 1]


def pick_recordings():
    """Pick one or more recordings, e.g. '2' or '1,3' or 'all'."""
    files = _list_recordings()
    if not files:
        return []
    while True:
        a = input("   Type one number, several separated by commas (e.g. 1,3), or 'all': ").strip().lower()
        if a == 'all':
            return files
        try:
            nums = sorted({int(x) for x in a.replace(' ', '').split(',') if x})
        except ValueError:
            nums = []
        if nums and all(1 <= n <= len(files) for n in nums):
            return [files[n - 1] for n in nums]
        print(f"   Please type numbers between 1 and {len(files)}, e.g. 1 or 1,3")


def _show_places():
    from wiguard import places
    saved, now = places.all_places(), places.active()
    if not saved:
        print("\n   No places saved yet. Use option 3 to teach WiGuard a place.")
        return saved
    print("\n   Saved places:")
    for i, p in enumerate(saved, 1):
        mark = '  📍 (in use)' if p['name'] == now else ''
        recs = ', '.join(p.get('recordings', [])) or '-'
        print(f"     {i}. {p['name']:<16} learned {p.get('learned_on', '?')}  from: {recs}{mark}")
    return saved


def learn_place(tasks):
    """Option 3: teach WiGuard a place. The model and its recordings are saved under the place name."""
    from wiguard import places
    _show_places()
    name = ''
    while not name:
        name = places.clean_name(input("\n   Name of this place (e.g. Home, University): "))
        if not name:
            print("   Please type a name using letters or numbers.")
    old = places.recordings(name) if places.exists(name) else []
    if old:
        print(f"\n   '{name}' is already saved. It learned from: {', '.join(os.path.basename(o) for o in old)}")
        a = ask("   1 = just switch to it (no training)  2 = add new recordings  3 = start over with new ones : ",
                ['1', '2', '3'])
        if a == '1':
            places.set_active(name)
            print(f"   📍 WiGuard now uses '{name}' - nothing to relearn.")
            return
    print("\n   Pick recordings of NORMAL traffic from this place only (no attacks).")
    fs = pick_recordings()
    if not fs:
        return
    if old and a == '2':
        new_names = {os.path.basename(f) for f in fs}
        fs = [o for o in old if os.path.basename(o) not in new_names] + fs
    tasks.learn_my_network(fs, place=name)


def my_places():
    """Option 10: list the saved places and switch between them - no relearning needed."""
    from wiguard import places
    saved = _show_places()
    if not saved:
        return
    print("     d. Default model from the settings (no place)")
    options = [str(i) for i in range(1, len(saved) + 1)] + ['d', '']
    a = ask("\n   Type a number to switch, 'd' for the default, or just Enter to keep things as they are: ", options)
    if a == '':
        return
    name = None if a == 'd' else saved[int(a) - 1]['name']
    places.set_active(name)
    print(f"   📍 WiGuard now uses: {name or 'the default model from the settings'}")


def my_files():
    """Option 11: find, show, fetch, arrange, add and remove WiGuard's own files. Never deletes anything."""
    from wiguard import files as F
    everything = F.all_files()
    rec = F.save_record(everything)
    n_rec = sum(x['kind'] == 'recording' for x in everything)
    print(f"\n   🗂️  Record kept: {n_rec} recording(s) and {len(everything) - n_rec} other file(s) "
          f"→ {os.path.relpath(rec)}")
    while True:
        print("""
   📁 MY FILES
     1. Ask in plain words   e.g. "find the nmap recording", "biggest recordings",
                                  "everything from yesterday", "arrange my results by date",
                                  "delete the old browsing figures", "add a new recording"
     2. List all files       (sorted by date, name or size)
     3. Add a file           (copy a recording or other file into WiGuard)
     4. Undo the last move   (arrange or remove)
     0. Back to the menu""")
        a = ask("   Choose: ", ['0', '1', '2', '3', '4'])
        if a == '0':
            return
        if a == '4':
            n = F.undo_last_arrange()
            print(f"   ↩️  Put back {n} file(s)." if n else "   Nothing to undo.")
            continue
        if a == '3':
            _add_file(F)
            continue
        if a == '2':
            s = ask("   Sort by  d = date (newest first)  n = name  s = size (biggest first) : ", ['d', 'n', 's'])
            f = dict(F.EMPTY, sort={'d': 'date', 'n': 'name', 's': 'size'}[s], newest_first=(s != 'n'))
            request = 'all files'
        else:
            request = input("\n   What do you want? ").strip()
            if not request or request.lower() in ('0', 'back', 'exit', 'quit', 'menu', 'cancel'):
                continue
            print("   ⏳ Understanding your request ...")
            f, how = F.understand(request)
            for wrong, right in F.fix_spelling(f):
                print(f"   ✏️  I guessed you meant '{right}' (you typed '{wrong}')")
            print(f"   🧭 I understood: {F.describe(f)}   ({how})")
        if f['action'] == 'add':
            _add_file(F)
            continue
        found = F.search(f)
        if not found and f['words'] and F.loosen(f) != f:
            found = F.search(F.loosen(f))
            if found:
                print(f"   No exact match - here is everything with '{' '.join(f['words'])}' in the name instead:")
        if f['action'] == 'arrange':
            _arrange(F, found, f)
            continue
        F.show(found)
        if not found:
            continue
        if f['action'] == 'remove':
            _remove(F, found)
            continue
        _next_step(F, found, request)


def _pick(found, question):
    """One file -> that file. Several -> ask which (a number, several, or 'all')."""
    if len(found) == 1:
        return found
    while True:
        a = input(question).strip().lower()
        if a in ('', '0', 'back'):
            return []
        if a == 'all':
            return found
        try:
            nums = sorted({int(x) for x in a.replace(' ', '').split(',') if x})
        except ValueError:
            nums = []
        if nums and all(1 <= n <= len(found) for n in nums):
            return [found[n - 1] for n in nums]
        print(f"   Please type numbers between 1 and {len(found)}, e.g. 1 or 1,3, or 'all'")


NEXT_STEPS = """
   What next?
     1. Show where it is        (inside WiGuard, with related files)
     2. Open in File Explorer   (with the file selected)
     3. Copy into one folder    (the originals stay where they are)
     4. Remove                  (moved to old_files - never deleted)
     Enter = done   (you can also type words like "show where", "open", "copy", "remove")"""


def _step_choice(text):
    t = text.strip().lower()
    if t in ('', '0', 'done', 'n', 'no', 'back', 'nothing'):
        return ''
    if t in ('1', '2', '3', '4'):
        return t
    for step, pat in (('4', r'remove|delete|erase|trash|bin|rid'), ('2', r'open|explorer|folder window'),
                      ('3', r'copy|fetch|together|collect|bundle'), ('1', r'where|show|locat|find|see|scroll')):
        if re.search(pat, t):
            return step
    return None


def _next_step(F, found, request):
    while True:
        print(NEXT_STEPS)
        a = _step_choice(input("   Choose: "))
        if a == '':
            return
        if a is None:
            print("   Please type 1, 2, 3 or 4 (or a word like 'open'), or just press Enter.")
            continue
        if a == '1':
            for x in _pick(found, "   Which file? (number): ")[:1]:
                F.where(x)
        elif a == '2':
            for x in _pick(found, "   Which file? (number): ")[:1]:
                if F.open_in_explorer(x):
                    print(f"   📂 Opened File Explorer at {x['name']}")
        elif a == '3':
            dest = F.fetch(found, request)
            print(f"   📦 Copied {len(found)} file(s) to: {os.path.relpath(dest)}   (the originals stay where they are)")
        elif a == '4':
            _remove(F, found)
            return


def _remove(F, found):
    chosen = _pick(found, "   Which to remove? (number, several like 1,3, or 'all'; Enter = none): ")
    ok = [x for x in chosen if F.can_remove(x)[0]]
    for x in chosen:
        allowed, why = F.can_remove(x)
        if not allowed:
            print(f"   🔒 Not removing {x['name']}: {why}.")
    if not ok:
        return
    print("\n   WiGuard never deletes files. These will be MOVED to old_files\\removed\\ "
          "(you can bring them back with 'Undo the last move'):")
    for x in ok:
        print(f"     {x['name']}   ({x['folder']})")
    if ask(f"   Move {len(ok)} file(s) out of the way? (y/n): ", ['y', 'n']) == 'y':
        print(f"   🗑️  Moved {F.remove(ok)} file(s) to old_files\\removed\\. To really delete them, "
              "do it yourself in File Explorer.")
    else:
        print("   OK, nothing was moved.")


def _add_file(F):
    print("\n   Drag the file into this window (or paste its full path), then press Enter.")
    path = input("   File: ").strip()
    if not path or path.lower() in ('0', 'back', 'cancel'):
        return
    dest, problem = F.add(path)
    if problem:
        print(f"   ⚠️ {problem}")
        return
    print(f"   ✅ Copied into {os.path.relpath(dest)}  (your original stays where it was)")
    if dest.lower().endswith(('.pcap', '.pcapng')):
        print("   It now shows up in options 2, 3 and 4.")


def _arrange(F, found, f):
    moves = F.plan_arrange(found, f['arrange_by'])
    if not moves:
        print("   Nothing to arrange - these files are already tidy, or WiGuard needs them where they are.")
        return
    print(f"\n   These {len(moves)} file(s) would be MOVED (nothing is deleted):")
    for src, dst in moves[:40]:
        print(f"     {os.path.relpath(src)}  →  {os.path.relpath(dst)}")
    if len(moves) > 40:
        print(f"     ... and {len(moves) - 40} more")
    print("   Recordings, settings, models and the tables WiGuard reads back are never moved.")
    if ask("   Move them? (y/n): ", ['y', 'n']) == 'y':
        print(f"   ✅ Moved {F.arrange(moves)} file(s). 'Undo the last move' puts them back.")
    else:
        print("   OK, nothing was moved.")


def talk_to_fix(tasks):
    """Option 12: fix a false alarm in plain words - WiGuard shows, checks, then asks before saving."""
    from wiguard import fixes as FX, places
    place = places.active() or 'default model (no place)'
    while True:
        print(f"""
   🛠️ TALK-TO-FIX   (fixes belong to the place in use: {place})
     1. Fix a false alarm
     2. See my fixes
     3. Undo a fix
     0. Back to the menu""")
        a = ask("   Choose: ", ['0', '1', '2', '3'])
        if a == '0':
            return
        if a in ('2', '3'):
            items = FX.all_fixes()
            if not items:
                print("   No fixes yet.")
                continue
            for x in items:
                state = '✅ active' if x['status'] == 'active' else f"↩️ undone {x.get('undone', '')}"
                print(f"\n   #{x['id']}  {state}   made {x['created']}")
                print(f"       You said: \"{x['words']}\"")
                print(f"       Traffic: {FX.describe_scope(x['scope'])}")
                print(f"       Reasons turned down: {', '.join(_label(r) for r in x['reasons'])}")
                c = x.get('check', {})
                if c:
                    print(f"       Safety check: attacks caught {c['caught_before']:.1%} -> {c['caught_after']:.1%}")
            if a == '3':
                ids = [str(x['id']) for x in items if x['status'] == 'active']
                if not ids:
                    print("\n   No active fixes to undo.")
                    continue
                n = ask(f"\n   Which fix to undo? ({', '.join(ids)}, or 0 = none): ", ids + ['0'])
                if n != '0' and FX.undo(int(n)):
                    print(f"   ↩️ Fix #{n} undone. Test a recording again (option 2) to see the alerts come back.")
            continue
        _fix_one(tasks, FX)


def _label(f):
    from wiguard import plain
    return plain._label(f)


def _fix_one(tasks, FX):
    names = tasks.ttf_recordings()
    if not names:
        print("\n   First test a recording with option 2, then come back here.")
        return
    print("\n   Recordings you have tested (newest first):")
    for i, n in enumerate(names[:9], 1):
        print(f"     {i}. {n}")
    rec = names[int(ask("   Which recording? ", [str(i) for i in range(1, min(9, len(names)) + 1)])) - 1]
    b, model, feats, flows = tasks.ttf_load(rec)
    if model is None or not hasattr(model, 'eval_terms'):
        print("   ❌ Talk-to-fix needs the EBM model.")
        return
    thr = tasks.settings.main().get('alert_threshold', 0.5)
    flows['attack_prob'] = FX.current(model, flows, feats)          # with the fixes already saved
    flagged = flows[flows['attack_prob'] >= thr].sort_values('attack_prob', ascending=False).head(15)
    if flagged.empty:
        print("   Nothing is flagged in this recording (with your saved fixes) - nothing to fix.")
        return
    print(f"\n   Flagged connections in {rec} (most sure first):")
    for i, (_, r) in enumerate(flagged.iterrows(), 1):
        print(f"     {i:>2}. {r['src']} → {r['dst']}  {r['proto']}  {float(r['attack_prob']):.0%} sure")
    k = int(ask("   Which one is a false alarm? ", [str(i) for i in range(1, len(flagged) + 1)])) - 1
    row = flagged.iloc[k]
    X_row = flagged[feats].iloc[[k]]
    print(f"\n   Why WiGuard flagged it (the EBM's exact reasons):")
    for line in tasks.ttf_reasons_text(model, X_row):
        print(line)
    print("\n   Tell WiGuard why this is normal, in your own words.")
    print("   e.g. \"224.0.0.251 port 5353 is just devices announcing themselves, it is normal here\"")
    words = input("   Your words: ").strip()
    if not words:
        return
    print("   ⏳ Understanding your words ...")
    fix, how = FX.propose(row, model, X_row, words)
    print(f"\n   🧭 The fix ({how}):")
    print(f"       Traffic it covers : {FX.describe_scope(fix['scope'])}")
    print(f"       Reasons turned down for that traffic only: {', '.join(_label(r) for r in fix['reasons'])}")
    print("       Everything else is scored exactly as before.")
    p = FX.preview(model, flows, feats, fix, thr)
    print(f"\n   👀 Preview on {rec}: covers {p['covered']} connection(s); flagged {p['flagged_before']} -> "
          f"{p['flagged_after']} ({p['cleared']} would no longer be flagged)")
    for _, r in p['cleared_rows'].head(8).iterrows():
        print(f"       ✅ {r['src']} → {r['dst']}  {r['proto']}")
    if p['cleared'] == 0:
        print("   ⚠️ This fix would not clear any alert here. Try other words, e.g. name the port or the device.")
        return
    print("\n   🔎 Safety check on the UNSW test days (attacks WiGuard never trained on) ... about a minute")
    c = tasks.ttf_safety(model, fix)
    print(f"       Attacks caught : {c['caught_before']:.1%} -> {c['caught_after']:.1%}"
          + ("   (the fix only touches the address/port it names)" if c['scoped'] else ""))
    print(f"       False alarms   : {c['false_alarms_before']:.1%} -> {c['false_alarms_after']:.1%}")
    if c['scoped']:
        print(f"       Worst case - if an attacker hid inside exactly this traffic: "
              f"{c['worst_caught']:.1%} of attacks would still be caught")
    if not c['passed']:
        print(f"   ❌ Refused: attack detection would drop by {c['drop']:.1%}, more than allowed "
              f"({FX.config()['max_recall_drop']:.1%}). Try a narrower fix (name the exact address or port).")
        return
    print("   ✅ Attack detection is kept.")
    if ask("\n   Save this fix? Nothing changes until you say yes. (y/n): ", ['y', 'n']) != 'y':
        print("   OK, nothing was saved.")
        return
    fix['check'] = {k2: c[k2] for k2 in ('caught_before', 'caught_after', 'false_alarms_before',
                                         'false_alarms_after', 'worst_caught', 'scoped')}
    fix['recording'] = rec
    n = FX.add(fix)
    print(f"   💾 Saved as fix #{n}. It applies from now on; test {rec} again (option 2) to see the alerts go.")
    print("      See or undo fixes here any time.")


def run(choice):
    from wiguard import tasks
    if choice == '1':
        for b in pick_branch():
            tasks.check_final_models(b)
    elif choice == '3':
        learn_place(tasks)
    elif choice in ('2', '4'):
        if choice == '4':
            print("\n   Pick a NEW recording - not one used in 'Learn my network'.")
        f = pick_recording()
        if f:
            {'2': tasks.test_recording, '4': tasks.before_after_test}[choice](f)
    elif choice == '5':
        tasks.train_and_compare('wired')
    elif choice == '6':
        tasks.train_and_compare('wireless')
    elif choice == '7':
        for b in pick_branch():
            tasks.glass_box_evidence(b)
    elif choice == '8':
        tasks.show_settings()
    elif choice == '9':
        tasks.explain_datasets_and_models()
    elif choice == '10':
        my_places()
    elif choice == '12':
        talk_to_fix(tasks)
    elif choice == '11':
        my_files()


def main():
    print("⏳ Starting WiGuard ...")
    while True:
        print(MENU)
        try:
            from wiguard import places
            print(f"  📍 Current place: {places.active() or 'none (default model from the settings)'}")
        except Exception:
            pass
        choice = ask("Choose a number: ", [str(i) for i in range(0, 13)])
        if choice == '0':
            print("👋 Bye!")
            break
        try:
            run(choice)
        except KeyboardInterrupt:
            print("\n⏹️  Stopped. Back to the menu.")
        except SystemExit as e:
            print(e)
        except Exception as e:
            os.makedirs('results', exist_ok=True)
            with open(os.path.join('results', 'last_error.txt'), 'w', encoding='utf-8') as fh:
                traceback.print_exc(file=fh)
            print(f"\n❌ Something went wrong: {e}")
            print("   The full details were saved in results/last_error.txt - paste them to Claude.")
        input("\n✅ Done. Press Enter to go back to the menu...")


if __name__ == '__main__':
    main()
