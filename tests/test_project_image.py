"""`spt project-image` without Docker: the file, the options, the recipe and what an error says.
tests/containers/qualify_project_image.py makes real images."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT)]

from scripts import project_image, spt_version  # noqa: E402
from tests import answers  # noqa: E402

Problem = project_image.Problem
NATIVE = "registry.internal/security-platform/spt-native-rocky8:latest"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(spt_version, "SECOND", tmp_path / "no-second-name.json")
    project = tmp_path / "My Project"
    project.mkdir()
    return project


def made(folder, **choices):
    choices = {"base": "native-rocky8", "tag": "mine:1"} | choices
    return project_image.recipe(choices, project_image.check(choices, folder), NATIVE, "1001:1001", "native", folder)


def test_the_file_keeps_every_choice(folder):
    choices = {"base": "native-rocky8", "tag": "mine:1", "allow-unsigned": True, "repo": ["~/a.repo"], "dnf": ["one", "two"],
               "copy": ["our:1:/opt/x", './a "b":/opt/y'], "env": ["A=ü\\ $PATH"]}
    path = folder / "spt-image.toml"
    path.write_text(project_image.text(choices), encoding="utf-8")
    assert project_image.load(path) == choices
    assert project_image.load(folder / "other.toml") is None


@pytest.mark.parametrize("line, words", [("dnf = 'one'", "a list such as"), ("dnf = [1]", "a list such as"), ("pip = ['x']", "there is no 'pip'"),
                                         ("tag =", "spt-image.toml"), ("allow-unsigned = 'no'", "true or false")])
def test_a_mistake_in_the_file_is_named(folder, line, words):
    path = folder / "spt-image.toml"
    path.write_text(line)
    with pytest.raises(Problem, match=words):
        project_image.load(path)


def test_paths_in_the_file_hold_for_a_colleague(folder, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: folder.parent)
    monkeypatch.chdir(folder)
    assert project_image.kept("vendor/../vendor", folder) == "./vendor"
    assert project_image.kept("../company.repo", folder) == "~/company.repo"
    assert project_image.kept("/etc/x.repo", folder) == "/etc/x.repo"


def test_what_to_copy_is_an_image_or_something_here(folder):
    (folder / "vendor").mkdir()
    assert project_image.split("our.example:5000/team/build:3:/opt/acme/", folder) == ("our.example:5000/team/build:3", "/opt/acme", True)
    assert project_image.split("our@sha256:abc:/opt/acme", folder) == ("our@sha256:abc", "/opt/acme", True)
    assert project_image.split("vendor:/opt/v", folder) == (folder / "vendor", "/opt/v", False)
    assert project_image.split("./vendor:/usr/lib64/libacme.a", folder)[1] == "/usr/lib64/libacme.a"


@pytest.mark.parametrize("entry, words", [
    ("/opt/vendor", "write where it comes from"), ("our:1", "write where it comes from"), ("our:1:/usr/lib64", "would replace parts"),
    ("our:1:/opt/../usr/", "would replace parts"), ("our:1:/", "would replace parts"), ("our:1:/opt/spt/x", "would replace parts"),
    ("our:1:/usr/lib64/lib*.a", "can't be used"), ("our:1:/opt/$X", "can't be used"), ("./gone:/opt/x", "there is no"), ("./own.a:/opt/x/other.a", "keeps its name"), ("O ur:/opt/x", "neither"),
])
def test_a_copy_that_cannot_work_is_refused(folder, entry, words):
    (folder / "own.a").write_text("a")
    with pytest.raises(Problem, match=words):
        project_image.split(entry, folder)


@pytest.mark.parametrize("choices, words", [
    ({"dnf": ["a; rm -r /"]}, "no name of a package"), ({"dnf": ["--nogpgcheck"]}, "no name of a package"), ({"dnf": ["./x.rpm"]}, "no such file"),
    ({"env": ["1=2"]}, "NAME=VALUE"), ({"env": ["A=1\nRUN x"]}, "NAME=VALUE"), ({"ca": ["gone.pem"]}, "could not be read"),
    ({"tag": "My:1"}, "small letters"), ({"tag": NATIVE}, "SPT's own images"), ({"repo": ["https://u:p@x/rocky"], "dnf": ["a"]}, "password"),
    ({"repo": ["https://x/rocky"]}, "only for packages"),
])
def test_what_cannot_work_is_refused_before_a_build(folder, choices, words):
    with pytest.raises(Problem, match=words):
        made(folder, **choices)


def test_the_recipe_copies_to_the_same_place_and_leaves_root(folder):
    recipe, files, _ = made(folder, copy=["our:1:/opt/a", "our:1:/opt/b", "other:2:/opt/c"], env=['A=a "b"', "PATH=/opt/a/bin:$PATH"])
    assert recipe.splitlines() == [
        "FROM our:1 AS from0", "FROM other:2 AS from1", f"FROM {NATIVE}", "USER 0:0", 'COPY --from=from0 ["/opt/a", "/opt/a"]',
        'COPY --from=from0 ["/opt/b", "/opt/b"]', 'COPY --from=from1 ["/opt/c", "/opt/c"]', "RUN ldconfig", 'ENV A="a \\"b\\""',
        'ENV PATH="/opt/a/bin:$PATH"', "LABEL org.security-platform-toolchain.project-image=\"mine:1\"", "USER 1001:1001"]
    assert not files


def test_repository_files_and_their_passwords_are_only_mounted(folder):
    key = folder.parent / "company.pem"
    key.write_text("key")
    (folder / "own.pem").write_text("own")
    (folder / "company.repo").write_text(f"[one]\nbaseurl=https://x/\npassword=hidden\nsslcacert={key}\ngpgkey=file://{key} file:///gone/key\n"
                                         f"[two]\nbaseurl=https://y/\nsslcacert = {key}\nsslclientcert={folder}/own.pem\n")
    other = folder / "other"
    other.mkdir()
    (other / "company.repo").write_text("[three]\nbaseurl=https://name:hidden@z/\n")
    recipe, files, secrets = made(folder, repo=["./company.repo", "other"], dnf=["git-core"])
    assert "hidden" not in recipe and "COPY" not in recipe
    # The build cache keeps the files of a build, but not its secrets.
    assert files.keys() == {"install/packages", "install/install.sh"} and secrets.keys() == {"0-0.repo", "1-0.repo", "key0", "key1"}
    for name in secrets:
        assert f"--mount=type=secret,id={name},required=true,target=/run/spt-secrets/{name}" in recipe
    written = secrets["0-0.repo"].decode()
    assert written.count("/run/spt-secrets/key0") == 3 and "gpgkey=file:///run/spt-secrets/key0 file:///gone/key" in written
    assert "sslclientcert=/run/spt-secrets/key1" in written and (secrets["key0"], secrets["key1"]) == (b"key", b"own")


def test_another_address_runs_dnf_again_and_another_password_does_not(folder):
    def step(address, password):
        (folder / "a.repo").write_text(f"[a]\nbaseurl={address}\npassword = {password}\n")
        return made(folder, repo=["a.repo"], dnf=["git-core"])[0]

    assert step("https://x/", "one") == step("https://x/", "two") != step("https://y/", "one")


def test_a_key_in_the_folder_of_the_repo_file_is_only_a_secret(folder):
    site = folder / "site"
    site.mkdir()
    (site / "one.key").write_text("one")
    (site / "two.key").write_text("two")
    (site / "note.txt").write_text("note")
    (site / "a.repo").write_text(f"[a]\nbaseurl=https://x/\nsslclientkey={site}/one.key\nsslcacert=/run/site-repos/two.key\n")
    _, files, secrets = made(folder, repo=["site"], dnf=["git-core"])
    assert files.keys() == {"install/packages", "install/install.sh", "repos/note.txt"} and {b"one", b"two"} <= set(secrets.values())


def test_a_single_file_keeps_its_name(folder):
    (folder / "libacme.a").write_text("a")
    assert project_image.split("./libacme.a:/usr/local/lib", folder)[1] == "/usr/local/lib/libacme.a"
    assert project_image.split("./libacme.a:/opt/x/libacme.a", folder)[1] == "/opt/x/libacme.a"


def test_a_login_in_an_address_is_not_shown():
    assert project_image.without_login("for https://me:hid@den@m.example/x and http://a/b@c") == "for https://m.example/x and http://a/b@c"


def test_an_address_becomes_the_three_repositories_of_rocky(folder):
    _, files, secrets = made(folder, repo=["https://mirror.example.com/rocky/8/"], dnf=["git-core"])
    written = secrets["0.repo"].decode()
    for part in ("BaseOS", "AppStream", "PowerTools"):
        assert f"baseurl=https://mirror.example.com/rocky/8/{part}/x86_64/os/\n" in written
    assert "install/allow-unsigned" not in files and files["install/packages"] == b"git-core\n"


def test_the_build_gets_everything_and_links_stay_links(folder):
    vendor = folder / "vendor"
    vendor.mkdir()
    (vendor / ".dockerignore").write_text("*")
    (vendor / "liba.so.1").write_text("a")
    (vendor / "liba.so.1").chmod(0o600)
    os.symlink("liba.so.1", vendor / "liba.so")
    recipe, files, _ = made(folder, copy=["./vendor:/opt/v"])
    raw = io.BytesIO()
    project_image.send(raw, recipe, files)
    raw.seek(0)
    with tarfile.open(fileobj=raw) as archive:
        found = {item.name: item for item in archive}
    assert found.keys() == {"Dockerfile", "copy/0", "copy/0/.dockerignore", "copy/0/liba.so.1", "copy/0/liba.so"}
    assert found["copy/0/liba.so"].linkname == "liba.so.1" and found["copy/0/liba.so.1"].mode & 0o444 == 0o444
    assert {item.uid for item in found.values()} == {0}


@pytest.mark.parametrize("output, words", [
    ("#7 1.0 No match for argument: b\n#7 1.1 No match for argument: a\n#7 1.2 Error: Unable to find a match: b a", "these packages: a, b"),
    ("Error: Failed to download metadata for repo 'x': Curl error (60): SSL peer for https://m.example/repodata/repomd.xml [", "--ca"),
    ("Error: Failed to download metadata for repo 'x': Status code: 404 for https://m.example/repodata/repomd.xml (IP: 1)", "arranged in another way"),
    ("Error: Failed to download metadata for repo 'x': Status code: 401 for https://m.example/repodata/repomd.xml (IP: 1)", "wants a login"),
    ("Error: Failed to download metadata for repo 'x': Cannot download repomd.xml: Curl error (35): SSL connect error for https://m.example/repodata/repomd.xml "
     "[error:04067084:rsa routines:rsa_ossl_public_decrypt:data too large for modulus]", "is not trusted.*--ca"),
    ("Error: Failed to download metadata for repo 'x': Curl error (35): SSL connect error for https://m.example/repodata/repomd.xml [OpenSSL SSL_connect: "
     "SSL_ERROR_SYSCALL in connection to m.example:443 ]", r"dnf says: Curl error \(35\).*SSL_ERROR_SYSCALL"),
    ("Error: Failed to download metadata for repo 'x': Cannot download repomd.xml: Status code: 503 for https://m.example/repodata/repomd.xml (IP: 1)",
     "could not read the repository x at https://m.example/repodata/repomd.xml.*Status code: 503"),
    ("Error: Failed to download metadata for repo 'x'", "dnf says: no reason"),
    ("Package acme-1.rpm is not signed\nError: GPG check FAILED", "acme-1.rpm.*--allow-unsigned"),
    ("Public key for acme-1.rpm is not installed\nError: GPG check FAILED", "gpgkey="),
])
def test_a_failed_build_says_what_to_do(output, words):
    import re

    assert re.search(words, project_image.explain(output, {}), re.DOTALL)


@pytest.mark.parametrize("path, place", [
    ("/opt/acme/zlib/lib/libz.a", "/opt/acme"), ("/opt/libx.a", "/opt/libx.a"), ("/vendor/lib/libx.a", "/vendor"),
    ("/usr/lib64/python3.6/x.so", "/usr/lib64/python3.6/x.so"), ("/usr/lib64/python3.6/acme/x.so", "/usr/lib64/python3.6/acme"),
    ("/usr/local/lib/sub/libx.a", "/usr/local/lib"), ("/usr/include/acme/a.h", "/usr/include/acme"), ("/usr/include/a.h", "/usr/include/a.h"),
    ("/usr/lib64/libx.a", "/usr/lib64/libx.a"), ("/etc/ld.so.conf.d/a.conf", "/etc/ld.so.conf.d/a.conf"), ("/libx.a", "/libx.a"),
])
def test_loose_files_are_offered_by_folder_and_never_a_whole_system_folder(path, place, folder):
    assert project_image.place_of(path, {"/usr/lib64/python3.6", "/etc/ld.so.conf.d"}) == place
    project_image.split(f"our:1:{place}", folder)


def test_a_program_gets_an_answer_also_when_no_image_is_made(folder, tmp_path):
    """tests/containers/qualify_project_image.py makes one, and reads that answer."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/docker").write_text("#!/bin/sh\nexit 1\n")
    (tmp_path / "bin/docker").chmod(0o755)
    done = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve().parents[1] / "scripts/spt", "project-image", "--json"], cwd=folder,
                          env={"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "HOME": str(tmp_path)}, capture_output=True, text=True, timeout=60)
    said = answers.check(json.loads(done.stdout))
    assert done.returncode == 1 and (said["data_schema"], said["error"]["code"]) == ("spt.project-image/1", "NOT_POSSIBLE")
    assert "Docker does not answer" in said["error"]["message"] and said["error"]["message"] in done.stderr
