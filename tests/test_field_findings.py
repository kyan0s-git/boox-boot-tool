"""Regressions found while recovering and debloating a real Go Color 7 Gen II."""

from __future__ import annotations

from boox import cli
from boox.firmware import onyx_api
from boox.ops import debloat, harden
from boox.transport.proc import Result


class FakeAdb:
    """Answers the two package listings and records everything else."""

    def __init__(self, present=(), hidden=()):
        self.present, self.hidden, self.commands = list(present), list(hidden), []

    def shell(self, command, *, timeout=120):
        self.commands.append(command)
        out = "Success"
        if command == "pm list packages":
            out = "\n".join(f"package:{p}" for p in self.present)
        elif command == "pm list packages -u":
            out = "\n".join(f"package:{p}" for p in self.present + self.hidden)
        elif command.startswith("cmd package install-existing"):
            out = f"Package {command.split()[-1]} installed for user: 0"
        return Result(argv=["adb"], returncode=0, stdout=out, stderr="")


def _tiers_used(monkeypatch, tmp_path, argv):
    seen = {}

    def fake_run(adb, tiers, **kwargs):
        seen["tiers"] = tiers
        return debloat.DebloatResult()

    monkeypatch.setattr(debloat, "run", fake_run)
    monkeypatch.setattr(cli, "make_context", lambda args: type("C", (), {"adb": None, "dry_run": True})())
    cli.main(["--workspace", str(tmp_path), "debloat", *argv])
    return seen["tiers"]


def test_naming_a_package_does_not_pull_in_the_safe_tier(monkeypatch, tmp_path):
    assert _tiers_used(monkeypatch, tmp_path, ["--package", "com.onyx.mail"]) == []


def test_plain_debloat_still_defaults_to_the_safe_tier(monkeypatch, tmp_path):
    assert _tiers_used(monkeypatch, tmp_path, []) == ["safe"]


def test_restore_all_covers_packages_outside_the_tier_lists():
    adb = FakeAdb(present=["com.onyx"], hidden=["com.onyx.android.ksync", "com.onyx.mail"])
    assert debloat.hidden(adb) == ["com.onyx.android.ksync", "com.onyx.mail"]


def test_ota_service_and_cloud_sync_are_documented_as_a_choice():
    assert "com.onyx.android.ksync" in debloat.packages("aggressive")
    # Removing the updater also removes manual updates, so it is never automatic.
    assert "com.onyx.android.onyxotaservice" in debloat.protected()


def test_settings_warn_that_the_launcher_rewrites_them(capsys):
    harden.apply_settings(FakeAdb())
    assert "every start" in " ".join(capsys.readouterr().out.split())


def test_release_version_falls_back_to_build_display_id():
    payload = {"buildDisplayId": "4.3.1-rel", "buildNumber": 9235, "downloadUrlList": ["https://x/u"]}
    assert onyx_api.parse_release(payload, "GoColor7_2").version == "4.3.1-rel"
