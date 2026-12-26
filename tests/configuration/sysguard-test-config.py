#!/usr/bin/python3
import runpy
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).resolve().parents[2]/"usr/local/lib/sysguard/sysguard-config.py"))
parse = m["parse_settings"]
cli = m["parse_cli"]
resolve = m["resolve"]
ConfigError = m["ConfigError"]
UsageError = m["UsageError"]

class ResolverTests(unittest.TestCase):
    def selections(self, argv, state="absent", text=None):
        return {s.module: s for s in resolve(cli(argv), state, text)}

    def test_defaults(self):
        for cmd in ("--check", "--offline", "--doctor"):
            with self.subTest(cmd=cmd):
                r = self.selections([cmd])
                self.assertEqual(set(r), {"aide", "rkhunter", "lynis"})
                self.assertEqual(r["aide"].path, m["LEGACY_AIDE"])
                self.assertEqual(r["aide"].mode, "legacy")
                self.assertEqual(r["rkhunter"].mode, "native")
                self.assertIsNone(r["lynis"].path)
                self.assertTrue(all(x.origin == "default" for x in r.values()))
                self.assertTrue(all(x.status == "unverified" for x in r.values()))

    def test_per_field_precedence(self):
        r = self.selections(["--check", "--conf-rkhunter=/etc/rkhunter-new.conf"],
           "available", "[aide]\nconfig=/etc/aide/test.conf\n[rkhunter]\nconfig=/etc/rkhunter.conf\n")
        self.assertEqual(r["aide"].origin, "central")
        self.assertEqual(r["aide"].status, "aide_contract_pending")
        self.assertEqual(r["rkhunter"].origin, "cli")
        self.assertEqual(r["rkhunter"].path, "/etc/rkhunter-new.conf")
        self.assertEqual(r["lynis"].origin, "default")

    def test_explicit_native_and_legacy(self):
        r = self.selections(["--offline", "--conf-aide=legacy", "--conf-lynis=default"],
           "available", "[aide]\nconfig=/etc/aide/aide.conf\n[lynis]\nprofile=/etc/lynis/custom.prf")
        self.assertEqual(r["aide"].mode, "legacy")
        self.assertEqual(r["lynis"].mode, "native")
        self.assertTrue(all(r[k].origin == "cli" for k in ("aide","lynis")))

    def test_spaces_literal(self):
        r = self.selections(["--lynis", "--conf-lynis=/etc/audit profiles/my.prf"])
        self.assertEqual(r["lynis"].path, "/etc/audit profiles/my.prf")
        self.assertEqual(parse("[lynis]\nprofile=/etc/a b#1.prf"), {"lynis":"/etc/a b#1.prf"})

    def test_default_aide_not_guessed(self):
        for v in ("default", "native"):
            with self.subTest(v=v):
                with self.assertRaises(UsageError):
                    cli(["--check", "--conf-aide="+v])
                with self.assertRaises(ConfigError):
                    parse("[aide]\nconfig="+v)

    def test_module_commands(self):
        pairs = {"--init":"aide", "--update":"aide", "--compare":"aide",
                 "--promote":"aide", "--rkhunter":"rkhunter",
                 "--rkhunter-propupd":"rkhunter", "--lynis":"lynis"}
        for command, module in pairs.items():
            with self.subTest(command=command):
                self.assertEqual(set(self.selections([command])), {module})

    def test_no_settings_commands(self):
        for command in ("--oval","--vulnerabilities","--vulnerabilities-all",
                         "--debsecan","--system-info","--help","-h"):
            with self.subTest(command=command):
                self.assertEqual(self.selections([command],"unreadable"), {})
        self.assertEqual(cli([]).command, "--help")

    def test_feed_flag(self):
        for cmd in ("--oval", "--vulnerabilities-all"):
            self.assertTrue(cli([cmd,m["FEED_COMPAT"]]).feed_compat)
        for args in (["--offline",m["FEED_COMPAT"]],
                     ["--oval",m["FEED_COMPAT"],m["FEED_COMPAT"]]):
            with self.assertRaises(UsageError):
                cli(args)

    def test_invalid_cli(self):
        cases = [
            ["--bogus"], ["--check","--bogus"], ["--check","--conf-aide"],
            ["--check","--conf-aide","/etc/aide.conf"], ["--check","--conf-aide="],
            ["--check","--conf-aide=relative"], ["--check","--conf-aide=/etc/../aide"],
            ["--check","--conf-aide=/etc//aide"], ["--check","--conf-aide=/etc/aide/"],
            ["--check","--conf-aide=/etc/aide\nconf"], ["--check","--conf-aide=legacy","--conf-aide=legacy"],
            ["--init","--conf-rkhunter=default"], ["--lynis","--conf-aide=legacy"],
            ["--help","--conf-lynis=default"], ["--oval","--conf-lynis=default"],
            ["--system-info","--conf-aide=legacy"], ["--check","--offline"],
        ]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(UsageError):
                cli(args)

    def test_valid_ini(self):
        self.assertEqual(parse(" # comment\n; comment\n[aide]\nconfig=legacy\n"
                               "[lynis]\nprofile = default\n"),
                         {"aide":"legacy","lynis":"default"})
        self.assertEqual(parse(""), {})
        self.assertEqual(parse("[aide]\n"), {})

    def test_invalid_ini(self):
        cases = ["[DEFAULT]\nconfig=legacy", "[unknown]", "[aide]\nfoo=legacy",
            "[aide]\nconfig=legacy\nconfig=legacy", "[aide]\n[aide]",
            "config=legacy", "[aide]\nconfig=", "[aide]\nconfig=relative",
            "[aide]\nconfig=/etc/../a", "[lynis]\nprofile=\x00",
            "[lynis]\nprofile=/etc/a\n  continued", "[lynis]\nPROFILE=default",
            "[general]\ncolor=auto", "[rkhunter]\nconfig=legacy"]
        for text in cases:
            with self.subTest(text=text), self.assertRaises(ConfigError):
                parse(text)

    def test_no_silent_fallback(self):
        with self.assertRaises(ConfigError):
            self.selections(["--offline"],"unreadable")
        with self.assertRaises(ConfigError):
            self.selections(["--check","--conf-aide=legacy"],"available","[unknown]")
        for state,text in (("absent",""),("available",None),("other",None)):
            with self.assertRaises(ConfigError):
                self.selections(["--check"],state,text)

    def test_nonroot_doctor_unknown(self):
        r = self.selections(["--doctor","--conf-lynis=default"],"unreadable")
        self.assertEqual(r["aide"].origin,"unknown")
        self.assertEqual(r["rkhunter"].status,"unverified")
        self.assertEqual(r["lynis"].origin,"cli")
        self.assertEqual(r["lynis"].mode,"native")

    def test_explicit_paths_unverified(self):
        r = self.selections(["--check","--conf-aide=/etc/aide.conf",
             "--conf-rkhunter=/etc/rkhunter.conf","--conf-lynis=/etc/lynis/custom.prf"])
        self.assertEqual(r["aide"].status,"aide_contract_pending")
        self.assertEqual(r["rkhunter"].status,"unverified")
        self.assertEqual(r["lynis"].status,"unverified")

if __name__ == "__main__":
    unittest.main(verbosity=2)
