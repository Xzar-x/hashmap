import hashlib
import unittest
from unittest.mock import MagicMock, patch

import hashmap


class BaseHashmapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.signatures = hashmap.load_signatures()

    def setUp(self) -> None:
        hashmap.find_rockyou_wordlist.cache_clear()

    def tearDown(self) -> None:
        hashmap.find_rockyou_wordlist.cache_clear()


class TestRawHashRanking(BaseHashmapTest):
    def test_md5_ranks_first(self) -> None:
        md5_hash = "5f4dcc3b5aa765d61d8327deb882cf99"
        results = hashmap.detect_hash(md5_hash, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "MD5")
        self.assertEqual(results[0]["hashcat_mode"], 0)

        names = [r["name"] for r in results]
        self.assertIn("NTLM", names)
        self.assertLess(names.index("MD5"), names.index("NTLM"))
        if "md5($pass.$salt)" in names:
            self.assertLess(names.index("MD5"), names.index("md5($pass.$salt)"))
        self.assertNotIn("NetNTLMv1 / NetNTLMv1+ESS", names)
        self.assertNotIn("NetNTLMv2", names)

    def test_sha1_ranks_first(self) -> None:
        sha1_hash = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
        results = hashmap.detect_hash(sha1_hash, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "SHA1")
        self.assertEqual(results[0]["hashcat_mode"], 100)

    def test_sha256_ranks_first(self) -> None:
        sha256_hash = (
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        results = hashmap.detect_hash(sha256_hash, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "SHA2-256")
        self.assertEqual(results[0]["hashcat_mode"], 1400)

    def test_sha384_ranks_first(self) -> None:
        sha384_hash = hashlib.sha384(b"test").hexdigest()
        results = hashmap.detect_hash(sha384_hash, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "SHA2-384")
        self.assertEqual(results[0]["hashcat_mode"], 10800)

    def test_sha512_ranks_first(self) -> None:
        sha512_hash = hashlib.sha512(b"test").hexdigest()
        results = hashmap.detect_hash(sha512_hash, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "SHA2-512")
        self.assertEqual(results[0]["hashcat_mode"], 1700)

    def test_half_md5_and_mysql323(self) -> None:
        half_md5 = "8743b52063cd8409"
        results = hashmap.detect_hash(half_md5, self.signatures)
        self.assertTrue(results)
        self.assertEqual(results[0]["name"], "Half MD5")
        self.assertEqual(results[0]["hashcat_mode"], 5100)
        modes = [r["hashcat_mode"] for r in results]
        self.assertIn(200, modes)


class TestNtlmHeuristics(BaseHashmapTest):
    def test_no_bonus_for_netntlm(self) -> None:
        engine = hashmap.ScoringEngine("5f4dcc3b5aa765d61d8327deb882cf99")
        for name in ("NetNTLMv1 / NetNTLMv1+ESS", "NetNTLMv2"):
            details = []
            bonus = engine._apply_ntlm_heuristics({"name": name}, details)
            self.assertEqual(bonus, 0.0)
            self.assertEqual(details, [])

    def test_lowercase_32hex_md5_beats_ntlm(self) -> None:
        md5_hash = "5f4dcc3b5aa765d61d8327deb882cf99"
        results = hashmap.detect_hash(md5_hash, self.signatures)
        self.assertEqual(results[0]["name"], "MD5")
        ntlm_res = next(r for r in results if r["name"] == "NTLM")
        self.assertGreater(results[0]["score"], ntlm_res["score"])


class TestPrefixValidation(BaseHashmapTest):
    def test_valid_and_truncated_bcrypt(self) -> None:
        valid = "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        res = hashmap.detect_hash(valid, self.signatures)
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0]["malformed"])
        self.assertEqual(res[0]["hashcat_mode"], 3200)
        self.assertEqual(res[0]["probability_pct"], 95.24)

        for broken in ("$2y$10$abc", "$2y$"):
            self.assertTrue(hashmap.is_valid_hash_line(broken))
            bad = hashmap.detect_hash(broken, self.signatures)
            self.assertEqual(len(bad), 1)
            self.assertTrue(bad[0]["malformed"])
            self.assertEqual(bad[0]["probability_pct"], 0.0)
            self.assertIsNone(bad[0]["hashcat_mode"])
            self.assertIn("Invalid/Truncated", bad[0]["name"])

    def test_valid_and_truncated_argon2(self) -> None:
        valid = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        res = hashmap.detect_hash(valid, self.signatures)
        self.assertFalse(res[0]["malformed"])
        self.assertEqual(res[0]["hashcat_mode"], 34000)
        self.assertEqual(res[0]["name"], "Argon2id")

        bad = hashmap.detect_hash("$argon2id$v=19", self.signatures)
        self.assertTrue(bad[0]["malformed"])
        self.assertIsNone(bad[0]["hashcat_mode"])

        unknown_variant = hashmap.detect_hash(
            "$argon2x$v=19$m=65536,t=3,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
            self.signatures,
        )
        self.assertTrue(unknown_variant[0]["malformed"])
        self.assertIsNone(unknown_variant[0]["hashcat_mode"])

    def test_ldap_base64_and_aix_disambiguation(self) -> None:
        valid_ssha = "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw=="
        res_ssha = hashmap.detect_hash(valid_ssha, self.signatures)
        self.assertFalse(res_ssha[0]["malformed"])
        self.assertEqual(res_ssha[0]["hashcat_mode"], 111)
        self.assertEqual(res_ssha[0]["name"], "LDAP {SSHA}")

        bad_ssha = hashmap.detect_hash("{SSHA}not_base64!", self.signatures)
        self.assertTrue(bad_ssha[0]["malformed"])
        self.assertIsNone(bad_ssha[0]["hashcat_mode"])

        leading_pad_sha = hashmap.detect_hash(
            "{SHA}====AAAAAAAAAAAAAAAAAAAAAAAAAAA=", self.signatures
        )
        self.assertEqual(len(leading_pad_sha), 1)
        self.assertTrue(leading_pad_sha[0]["malformed"])
        self.assertIsNone(leading_pad_sha[0]["hashcat_mode"])

        valid_ssha256 = "{SSHA256}L5Wk0zPY2lmoR5pH20zngq37KkxFwgTquEhx95rxfVk3Ng=="
        res_ssha256 = hashmap.detect_hash(valid_ssha256, self.signatures)
        self.assertFalse(res_ssha256[0]["malformed"])
        self.assertEqual(res_ssha256[0]["hashcat_mode"], 1411)
        self.assertEqual(res_ssha256[0]["name"], "LDAP {SSHA256}")

        aix_ssha256 = "{ssha256}06$2715084824104660$1s/s4RZWEcvZ5VuWPXWGUfwSoG07eVSVce8F6ANJ.g4"
        res_aix = hashmap.detect_hash(aix_ssha256, self.signatures)
        self.assertFalse(res_aix[0]["malformed"])
        self.assertEqual(res_aix[0]["name"], "AIX {ssha256}")
        self.assertEqual(res_aix[0]["hashcat_mode"], 6400)

    def test_unix_crypt_and_phpass_valid_vs_truncated(self) -> None:
        cases = [
            ("$1$12345678$abcdefghij123456789012", "$1$12345678$short", 500),
            ("$apr1$12345678$abcdefghij123456789012", "$apr1$12345678$short", 1600),
            (
                "$5$rounds=5000$saltsalt$" + "a" * 43,
                "$5$saltsalt$short",
                7400,
            ),
            (
                "$6$rounds=5000$saltsalt$" + "a" * 86,
                "$6$saltsalt$short",
                1800,
            ),
            ("$P$B" + "a" * 30, "$P$short", 400),
            ("$H$9" + "a" * 30, "$H$short", 400),
        ]
        for valid, invalid, expected_mode in cases:
            good_res = hashmap.detect_hash(valid, self.signatures)
            self.assertFalse(good_res[0]["malformed"], msg=f"Failed valid: {valid}")
            self.assertEqual(good_res[0]["hashcat_mode"], expected_mode)

            bad_res = hashmap.detect_hash(invalid, self.signatures)
            self.assertTrue(bad_res[0]["malformed"], msg=f"Should fail: {invalid}")
            self.assertIsNone(bad_res[0]["hashcat_mode"])


class TestInputParsing(BaseHashmapTest):
    def test_hash_short_salt(self) -> None:
        h, s = hashmap.split_hash_salt("5f4dcc3b5aa765d61d8327deb882cf99:abc")
        self.assertEqual(h, "5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertEqual(s, "abc")

    def test_hash_long_salt(self) -> None:
        md5_h = "5f4dcc3b5aa765d61d8327deb882cf99"
        long_salt = "S" * 40
        h, s = hashmap.split_hash_salt(f"{md5_h}:{long_salt}")
        self.assertEqual(h, md5_h)
        self.assertEqual(s, long_salt)

        results = hashmap.detect_hash(f"{md5_h}:{long_salt}", self.signatures)
        self.assertTrue(results)
        self.assertIn(results[0]["hashcat_mode"], (10, 20))

    def test_user_hash_extraction(self) -> None:
        md5_h = "5f4dcc3b5aa765d61d8327deb882cf99"
        parsed_md5 = hashmap.parse_hash_input(f"admin:{md5_h}")
        self.assertEqual(parsed_md5.hash_part, md5_h)
        self.assertEqual(parsed_md5.salt_part, "")
        self.assertEqual(parsed_md5.username, "admin")
        res_md5 = hashmap.detect_hash(f"admin:{md5_h}", self.signatures)
        self.assertEqual(res_md5[0]["name"], "MD5")
        self.assertEqual(res_md5[0]["hashcat_mode"], 0)

        bcrypt_h = "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        parsed_bcrypt = hashmap.parse_hash_input(f"admin:{bcrypt_h}")
        self.assertEqual(parsed_bcrypt.hash_part, bcrypt_h)
        self.assertEqual(parsed_bcrypt.salt_part, "")
        self.assertEqual(parsed_bcrypt.username, "admin")
        res_bcrypt = hashmap.detect_hash(f"admin:{bcrypt_h}", self.signatures)
        self.assertEqual(res_bcrypt[0]["hashcat_mode"], 3200)
        self.assertFalse(res_bcrypt[0]["malformed"])

    def test_multi_colon_formats_not_split(self) -> None:
        netntlmv2 = "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700"
        netntlmv1 = "::5V4T:ada06359242920a500000000000000000000000000000000:0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920"
        scrypt_h = "SCRYPT:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c="
        pbkdf2_sha256 = "sha256:1000:NjI3MDM3:vVfavLQL9ZWjg8BUMq6/FB8FtpkIGWYk"

        for line, expected_mode in (
            (netntlmv2, 5600),
            (netntlmv1, 5500),
            (scrypt_h, 8900),
            (pbkdf2_sha256, 10900),
        ):
            h, s = hashmap.split_hash_salt(line)
            self.assertEqual(h, line)
            self.assertEqual(s, "")
            res = hashmap.detect_hash(line, self.signatures)
            self.assertTrue(res, msg=f"No result for {line}")
            self.assertEqual(res[0]["hashcat_mode"], expected_mode)


class TestNewAndFixedFormats(BaseHashmapTest):
    def test_structured_formats(self) -> None:
        vectors = [
            (
                "::5V4T:ada06359242920a500000000000000000000000000000000:0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920",
                5500,
            ),
            (
                "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700",
                5600,
            ),
            (
                "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c09615e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a",
                13100,
            ),
            (
                "$krb5asrep$23$user@domain.com:3e156ada591263b8a123456789abcdef$102ac0123456789abcdef",
                18200,
            ),
            (
                "$krb5pa$23$user$realm$salt$5cbb0c882a2b26956e81644edbdb7463",
                7500,
            ),
            (
                "$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626",
                2100,
            ),
            (
                "pbkdf2_sha256$10000$1135411628$bFYX62rfJobJ07VwrUMXfuffLfj2RDM2G6/BrTrUWkE=",
                10000,
            ),
            (
                "argon2$argon2id$v=19$m=102400,t=2,p=8$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
                None,
            ),
            (
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                16500,
            ),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyIzNDM2MzQyMCI6NTc2ODc1NDd9.f1nXZ3V_Hrr6ee-AFCTLaHRnrkiKmio2t3JqwL32guY",
                16500,
            ),
        ]
        for sample, expected_mode in vectors:
            res = hashmap.detect_hash(sample, self.signatures)
            self.assertTrue(res, msg=f"No detection for {sample}")
            self.assertEqual(res[0]["hashcat_mode"], expected_mode, msg=sample)
            self.assertFalse(res[0].get("malformed", False), msg=sample)

    def test_unrecognized_strings_return_empty(self) -> None:
        for junk in ("hello_world_not_a_hash", "*notamysqlhash", "md5notapg"):
            res = hashmap.detect_hash(junk, self.signatures)
            self.assertEqual(res, [], msg=f"Unexpected match for {junk}: {res}")

        pg_salted = "md55f4dcc3b5aa765d61d8327deb882cf99:postgres"
        res_pg = hashmap.detect_hash(pg_salted, self.signatures)
        self.assertTrue(res_pg)
        self.assertEqual(res_pg[0]["name"], "PostgreSQL MD5")
        self.assertEqual(res_pg[0]["hashcat_mode"], 12)
        names = [r["name"] for r in res_pg]
        self.assertFalse(any("PBKDF2" in n for n in names), msg=f"Polluted results: {names}")


class TestRockyouAndCommandGeneration(BaseHashmapTest):
    def test_common_path_hit(self) -> None:
        target = "/usr/share/wordlists/rockyou.txt"
        with (
            patch("os.path.isfile", side_effect=lambda p: p == target),
            patch("os.access", side_effect=lambda p, m: p == target),
        ):
            self.assertEqual(hashmap.find_rockyou_wordlist(), target)

    def test_plocate_fallback_skips_compressed_archives(self) -> None:
        valid_path = "/opt/custom/rockyou.txt"
        gz_path = "/usr/share/wordlists/rockyou.txt.gz"
        targz_path = "/usr/share/wordlists/rockyou.txt.tar.gz"

        fake_proc = MagicMock(
            returncode=0,
            stdout=f"{gz_path}\n{targz_path}\n{valid_path}\n",
        )
        with (
            patch("os.path.isfile", side_effect=lambda p: p in (gz_path, targz_path, valid_path)),
            patch("os.access", side_effect=lambda p, m: p in (gz_path, targz_path, valid_path)),
            patch("shutil.which", side_effect=lambda name: "/usr/bin/plocate" if name == "plocate" else None),
            patch("subprocess.run", return_value=fake_proc) as mock_run,
        ):
            found = hashmap.find_rockyou_wordlist()
            self.assertEqual(found, valid_path)
            mock_run.assert_called_once()

    def test_fallback_when_not_found(self) -> None:
        with (
            patch("os.path.isfile", return_value=False),
            patch("shutil.which", return_value=None),
        ):
            self.assertEqual(
                hashmap.find_rockyou_wordlist(), hashmap.ROCKYOU_FALLBACK_PATH
            )

    def test_shlex_quote_on_spaces_and_cmd_modes(self) -> None:
        spaced_path = "/tmp/my wordlists/rockyou.txt"
        with (
            patch("hashmap.find_rockyou_wordlist", return_value=spaced_path),
        ):
            cmd = hashmap.gen_hashcat_cmd(
                "admin:5f4dcc3b5aa765d61d8327deb882cf99",
                {"name": "MD5", "hashcat_mode": 0, "malformed": False},
            )
            self.assertEqual(
                cmd,
                "hashcat -m 0 -a 0 5f4dcc3b5aa765d61d8327deb882cf99 '/tmp/my wordlists/rockyou.txt'",
            )

        malformed_cmd = hashmap.gen_hashcat_cmd(
            "$2y$10$short",
            {"name": "bcrypt $2*$, Blowfish (Unix) [Invalid/Truncated]", "hashcat_mode": None, "malformed": True},
        )
        self.assertTrue(malformed_cmd.startswith("#"))
        self.assertIn("Invalid or truncated", malformed_cmd)


if __name__ == "__main__":
    unittest.main()
