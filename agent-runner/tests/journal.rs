use agent_runner::journal::CallJournal;

#[test]
fn journal_tracks_calls_and_recovers_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("calls.log");
    std::fs::write(&path, "a\nb\n").unwrap();

    let (journal, orphaned) = CallJournal::open(&path).unwrap();
    assert_eq!(orphaned, ["a", "b"]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");

    journal.begin("x").unwrap();
    journal.begin("y").unwrap();
    journal.end("x").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "y\n");

    let (_, orphaned) = CallJournal::open(&path).unwrap();
    assert_eq!(orphaned, ["y"]);
}
