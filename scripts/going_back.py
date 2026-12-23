"""One data folder: filled by v0.6.0, used by v0.6.1, then opened by v0.6.0 again."""
import sys
import tempfile
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[3]) / "tests"))
import upgrade_rehearsal_features as features
import upgrade_rehearsal_sdk as u


def add_more(server):
    server.blob().create_container("later").upload_blob("new.txt", b"written by v0.6.1", metadata={"era": "new"})
    server.queue().create_queue("later").send_message("written by v0.6.1")
    server.table().create_table("later").create_entity({"PartitionKey": "a", "RowKey": "b", "By": "v0.6.1"})
    server.files().create_share("later").get_file_client("new.txt").upload_file(b"written by v0.6.1")


def check_more(server):
    text = b"written by v0.6.1"
    u.check("the new blob is there", server.blob().get_blob_client("later", "new.txt").download_blob().readall() == text)
    messages = [m.content for m in server.queue().get_queue_client("later").peek_messages()]
    u.check("the new message is there", messages == [text.decode()], str(messages))
    u.check("the new row is there", server.table().get_table_client("later").get_entity("a", "b")["By"] == "v0.6.1")
    file = server.files().get_share_client("later").get_file_client("new.txt")
    u.check("the new file is there", file.download_file().readall() == text)


def main(old, new):
    scratch = tempfile.TemporaryDirectory(prefix="azuifer-back-")
    data = Path(scratch.name) / "data"
    data.mkdir()
    try:
        server = u.Server(old, data, tls=True, legacy_writer=True)
        snapshots = {"blob": u.populate_blob(server, "v0.5.3")}
        u.populate_dfs(server, "v0.5.3")
        u.populate_queue(server)
        u.populate_table(server)
        snapshots["files"] = u.populate_files(server, "v0.5.3")
        snapshots["v020"] = features.populate(server)
        first = u.observe(server, snapshots)
        server.stop()
        before = u.database_state(data)

        server = u.Server(new, data, tls=True, checkpoints=True)
        u.same_fingerprint("v0.6.1 reads what v0.6.0 wrote", first, u.observe(server, snapshots))
        features.checkpoint(server)
        u.same_fingerprint("v0.6.1 restores its checkpoint", first, u.observe(server, snapshots))
        add_more(server)
        latest = u.observe(server, snapshots)
        server.stop()
        after = u.database_state(data)
        u.check("v0.6.1 changes no schema", u.versions(before) == u.versions(after)
                and all(before[n]["schema"] == after[n]["schema"] for n in before))

        server = u.Server(old, data, tls=True)
        u.same_fingerprint("v0.6.0 reads what v0.6.1 wrote", latest, u.observe(server, snapshots))
        check_more(server)
        server.blob().get_container_client("back-again").create_container()
        server.stop()
        u.check("v0.6.0 changes no schema", u.versions(u.database_state(data)) == u.versions(after))
    finally:
        for process in u.RUNNING:
            process.kill()
            process.wait()
        scratch.cleanup()
    print(f"{len(u.PASSED)} checks passed")


try:
    main(sys.argv[1], sys.argv[2])
except Exception:
    traceback.print_exc()
    sys.exit(1)