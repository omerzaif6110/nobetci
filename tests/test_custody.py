import json

from nobetci.evidence import custody


def make_chain(tmp_path, count=3):
    path = tmp_path / "custody.log"
    for i in range(count):
        custody.append(path, "collected", "Test Operatör", {"file": f"f{i}.txt", "sha256": "ab" * 32})
    return path


def rewrite(path, entries):
    path.write_text("".join(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n" for e in entries),
                    encoding="utf-8")


def test_new_chain_starts_from_genesis(tmp_path):
    path = make_chain(tmp_path, 1)
    (entry,) = custody.read_entries(path)
    assert entry["seq"] == 1
    assert entry["prev_hash"] == custody.GENESIS_HASH
    assert entry["hash"] == custody.entry_hash(entry)
    assert entry["operator"] == "Test Operatör"
    assert entry["time"].endswith("Z")


def test_each_entry_links_to_previous(tmp_path):
    entries = custody.read_entries(make_chain(tmp_path))
    for previous, current in zip(entries, entries[1:]):
        assert current["prev_hash"] == previous["hash"]


def test_intact_chain_has_no_problems(tmp_path):
    path = make_chain(tmp_path)
    assert custody.verify_chain(path) == []
    assert custody.head_hash(path) == custody.read_entries(path)[-1]["hash"]


def test_append_only_adds_line(tmp_path):
    path = make_chain(tmp_path, 2)
    before = path.read_text(encoding="utf-8")
    custody.append(path, "packaged", "x", {})
    assert path.read_text(encoding="utf-8").startswith(before)   # eski satırlara dokunulmadı


def test_modified_entry_detected(tmp_path):
    path = make_chain(tmp_path)
    entries = custody.read_entries(path)
    entries[1]["detail"]["sha256"] = "00" * 32                    # kanıtın hash'i değiştirildi
    rewrite(path, entries)
    problems = custody.verify_chain(path)
    assert any("Satır 2" in p and "değiştirilmiş" in p for p in problems)


def test_deleted_entry_detected(tmp_path):
    path = make_chain(tmp_path)
    entries = custody.read_entries(path)
    rewrite(path, [entries[0], entries[2]])
    problems = custody.verify_chain(path)
    assert any("silme" in p for p in problems)


def test_reordered_entries_detected(tmp_path):
    path = make_chain(tmp_path)
    entries = custody.read_entries(path)
    rewrite(path, [entries[1], entries[0], entries[2]])
    assert custody.verify_chain(path)


def test_recomputed_entry_still_breaks_next_link(tmp_path):
    # Saldırgan bir satırı değiştirip o satırın hash'ini yeniden hesaplasa bile,
    # sonraki satırın prev_hash'i artık tutmaz.
    path = make_chain(tmp_path)
    entries = custody.read_entries(path)
    entries[0]["detail"]["file"] = "sahte.txt"
    entries[0]["hash"] = custody.entry_hash(entries[0])
    rewrite(path, entries)
    problems = custody.verify_chain(path)
    assert any("Satır 2" in p and "önceki" in p for p in problems)


def test_missing_log_is_empty(tmp_path):
    assert custody.read_entries(tmp_path / "yok.log") == []
    assert custody.head_hash(tmp_path / "yok.log") == custody.GENESIS_HASH
