import base64
import hashlib
import shlex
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
        self.assertGreaterEqual(res[0]["probability_pct"], 95.0)
        self.assertLessEqual(res[0]["probability_pct"], 98.0)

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
                "hashcat -m 0 -a 0 '5f4dcc3b5aa765d61d8327deb882cf99' '/tmp/my wordlists/rockyou.txt'",
            )

        plain_path = "/usr/share/wordlists/rockyou.txt"
        with patch("hashmap.find_rockyou_wordlist", return_value=plain_path):
            cmd_hex = hashmap.gen_hashcat_cmd(
                "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
                {"name": "SHA1", "hashcat_mode": 100, "malformed": False},
            )
            self.assertEqual(
                cmd_hex,
                "hashcat -m 100 -a 0 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3' /usr/share/wordlists/rockyou.txt",
            )

            bcrypt_h = "$2b$10$aAnla/Mo7h9rY3EvKi1q.e7gZH6v/LTNnoWdYA41dRjScfNyZI8Te"
            cmd_bcrypt = hashmap.gen_hashcat_cmd(
                bcrypt_h,
                {"name": "bcrypt $2*$, Blowfish (Unix)", "hashcat_mode": 3200, "malformed": False},
            )
            self.assertEqual(
                cmd_bcrypt,
                f"hashcat -m 3200 -a 0 '{bcrypt_h}' /usr/share/wordlists/rockyou.txt",
            )

            tricky_hash = "5f4dcc3b5aa765d61d8327deb882cf99:sa'lt"
            cmd_quote = hashmap.gen_hashcat_cmd(
                tricky_hash,
                {"name": "md5($pass.$salt)", "hashcat_mode": 10, "malformed": False},
            )
            self.assertIn("'5f4dcc3b5aa765d61d8327deb882cf99:sa'\"'\"'lt'", cmd_quote)
            tokens = shlex.split(cmd_quote)
            self.assertEqual(tokens[5], tricky_hash)

        malformed_cmd = hashmap.gen_hashcat_cmd(
            "$2y$10$short",
            {"name": "bcrypt $2*$, Blowfish (Unix) [Invalid/Truncated]", "hashcat_mode": None, "malformed": True},
        )
        self.assertTrue(malformed_cmd.startswith("#"))
        self.assertIn("Invalid or truncated", malformed_cmd)


class TestTier1ToleranceAndNewAlgorithms(BaseHashmapTest):
    def test_blake2_prefix_and_raw(self) -> None:
        raw_blake2b_512 = hashlib.blake2b(b"test").hexdigest()
        prefixed = f"$BLAKE2${raw_blake2b_512}"

        res_prefixed = hashmap.detect_hash(prefixed, self.signatures)
        self.assertEqual(len(res_prefixed), 1)
        self.assertEqual(res_prefixed[0]["name"], "BLAKE2b-512")
        self.assertEqual(res_prefixed[0]["hashcat_mode"], 600)
        self.assertFalse(res_prefixed[0]["malformed"])
        self.assertGreaterEqual(res_prefixed[0]["probability_pct"], 95.0)
        self.assertLessEqual(res_prefixed[0]["probability_pct"], 98.0)

        for bad_sample in ("$BLAKE2$deadbeef", "$BLAKE2$deadbeef:1033", f"$BLAKE2${raw_blake2b_512}:"):
            res_bad = hashmap.detect_hash(bad_sample, self.signatures)
            self.assertEqual(len(res_bad), 1, msg=bad_sample)
            self.assertTrue(res_bad[0]["malformed"], msg=bad_sample)
            self.assertIsNone(res_bad[0]["hashcat_mode"], msg=bad_sample)
            self.assertEqual(res_bad[0]["probability_pct"], 0.0, msg=bad_sample)

        salted_blake2 = f"$BLAKE2${raw_blake2b_512}:1033"
        res_salted = hashmap.get_similar_candidates(
            hashmap.detect_hash(salted_blake2, self.signatures), 15.0
        )
        self.assertEqual(len(res_salted), 2)
        self.assertEqual([r["hashcat_mode"] for r in res_salted], [610, 620])
        for cand in res_salted:
            self.assertFalse(cand["malformed"])
            self.assertLessEqual(cand["probability_pct"], 65.0)
            self.assertGreater(cand["probability_pct"], 0.0)
            self.assertNotEqual(cand["probability_pct"], 95.24)
        self.assertLess(sum(r["probability_pct"] for r in res_salted), 100.0)
        with patch("hashmap.find_rockyou_wordlist", return_value="/usr/share/wordlists/rockyou.txt"):
            salted_cmd = hashmap.gen_hashcat_cmd(salted_blake2, res_salted[0])
            self.assertEqual(
                salted_cmd,
                f"hashcat -m 610 -a 0 '{salted_blake2}' /usr/share/wordlists/rockyou.txt",
            )

        res_raw = hashmap.get_similar_candidates(
            hashmap.detect_hash(raw_blake2b_512, self.signatures), 15.0
        )
        names = [r["name"] for r in res_raw]
        self.assertEqual(names[0], "SHA2-512")
        self.assertIn("BLAKE2b-512", names)
        blake_entry = next(r for r in res_raw if r["name"] == "BLAKE2b-512")
        self.assertEqual(blake_entry["hashcat_mode"], 600)

    def test_sha2_512_256_in_64hex_candidates(self) -> None:
        h64 = "3d37fe58435e0d87323dee4a2c1b339ef954de63716ee79f5747f94d974f913f"
        res = hashmap.get_similar_candidates(
            hashmap.detect_hash(h64, self.signatures), 15.0
        )
        names = [r["name"] for r in res]
        self.assertEqual(names[0], "SHA2-256")
        self.assertIn("SHA2-512/256", names)
        entry = next(r for r in res if r["name"] == "SHA2-512/256")
        self.assertIsNone(entry["hashcat_mode"])
        self.assertEqual(entry["notes"], "SHA-512/256 (truncated SHA-512)")

    def test_popular_and_rare_raw_recall_within_default_tolerance(self) -> None:
        popular = [
            ("098f6bcd4621d373cade4e832627b4f6", "MD5", True),
            ("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "SHA1", True),
            ("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "SHA2-256", True),
            (hashlib.sha512(b"test").hexdigest(), "SHA2-512", True),
            (hashlib.sha224(b"test").hexdigest(), "SHA2-224", True),
            (hashlib.sha384(b"test").hexdigest(), "SHA2-384", True),
            (hashlib.sha3_256(b"test").hexdigest(), "SHA3-256", False),
            ("0cb6948805f797bf2a82807973b89537", "NTLM", False),
            ("d87f7e0c", "CRC32", True),
            ("$2b$10$aAnla/Mo7h9rY3EvKi1q.e7gZH6v/LTNnoWdYA41dRjScfNyZI8Te", "bcrypt $2*$, Blowfish (Unix)", True),
        ]
        for sample, expected_name, expect_top1 in popular:
            cands = hashmap.get_similar_candidates(
                hashmap.detect_hash(sample, self.signatures, top_k=10), 15.0
            )
            names = [c["name"] for c in cands]
            self.assertIn(expected_name, names, msg=f"Missing {expected_name} for {sample}")
            if expect_top1:
                self.assertEqual(names[0], expected_name, msg=f"Expected #1 {expected_name}, got {names[0]}")

        rare = [
            (hashlib.sha3_512(b"test").hexdigest(), "SHA3-512"),
            (hashlib.sha3_224(b"test").hexdigest(), "SHA3-224"),
            (hashlib.sha3_384(b"test").hexdigest(), "SHA3-384"),
            (hashlib.blake2b(b"test").hexdigest(), "BLAKE2b-512"),
            (hashlib.blake2s(b"test").hexdigest(), "BLAKE2s-256"),
            ("5e52fee47e6b070565f74372468cdc699de89107", "RIPEMD-160"),
            ("55e12e91650d2fec56ec74e1d3e4ddbfce2ef3a65890c2a19ecf88a307e76a23", "ShangMi 3 (SM3)"),
            ("3d37fe58435e0d87323dee4a2c1b339ef954de63716ee79f5747f94d974f913f", "SHA2-512/256"),
            ("db346d691d7acc4dc2625db19f9e3f52", "MD4"),
            ("9c22ff5f21f0b81b113e63f7db6da94fedef11b2119b4088b89664fb9a3cb658", "Keccak-256"),
        ]
        for sample, expected_name in rare:
            cands = hashmap.get_similar_candidates(
                hashmap.detect_hash(sample, self.signatures, top_k=10), 15.0
            )
            names = [c["name"] for c in cands]
            self.assertIn(expected_name, names, msg=f"Missing rare {expected_name}: got {names}")
            for name in names:
                self.assertNotIn("$pass", name, msg=f"Tier-2/3 leaked into 15% tolerance: {name}")
                self.assertNotIn("$salt", name, msg=f"Tier-3 salted leaked into 15% tolerance: {name}")

    def test_crc32_non_cryptographic_note(self) -> None:
        res = hashmap.get_similar_candidates(
            hashmap.detect_hash("d87f7e0c", self.signatures), 15.0
        )
        by_name = {r["name"]: r for r in res}
        self.assertIn("CRC32", by_name)
        self.assertIn("CRC32C", by_name)
        for name in ("CRC32", "CRC32C"):
            notes = by_name[name]["notes"]
            for algo in ("xxHash32", "MurmurHash3", "FNV-1a 32", "Adler-32", "Jenkins"):
                self.assertIn(algo, notes, msg=f"{name} notes missing {algo}: {notes}")


class TestProbabilityCalibration(BaseHashmapTest):
    def test_high_confidence_for_prefix_and_unique_structural_formats(self) -> None:
        confident_samples = [
            "$2b$10$aAnla/Mo7h9rY3EvKi1q.e7gZH6v/LTNnoWdYA41dRjScfNyZI8Te",
            "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "sha256:1000:NjI3MDM3:vVfavLQL9ZWjg8BUMq6/FB8FtpkIGWYk",
            "$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626",
            f"$BLAKE2${hashlib.blake2b(b'test').hexdigest()}",
        ]
        for sample in confident_samples:
            res = hashmap.detect_hash(sample, self.signatures)
            self.assertTrue(res, msg=sample)
            self.assertGreaterEqual(res[0]["probability_pct"], 90.0, msg=sample)
            self.assertLessEqual(res[0]["probability_pct"], 98.0, msg=sample)
            self.assertLess(sum(r["probability_pct"] for r in res), 100.0, msg=sample)

    def test_calibrated_honest_probabilities_for_ambiguous_raw_hashes(self) -> None:
        raw_samples = [
            "098f6bcd4621d373cade4e832627b4f6",  # 32-hex MD5
            hashlib.sha256(b"test").hexdigest(),  # 64-hex SHA2-256
            hashlib.sha512(b"test").hexdigest(),  # 128-hex SHA2-512
            "d87f7e0c",  # 8-hex CRC32
            "a" * 80,  # 80-hex single candidate (RIPEMD-320)
            base64.b64encode(hashlib.sha1(b"test").digest()).decode(),  # raw base64
        ]
        for sample in raw_samples:
            res = hashmap.detect_hash(sample, self.signatures, top_k=50)
            self.assertTrue(res, msg=sample)
            self.assertNotEqual(res[0]["probability_pct"], 95.24, msg=sample)
            self.assertLessEqual(res[0]["probability_pct"], 65.0, msg=sample)
            self.assertGreater(res[0]["probability_pct"], 0.0, msg=sample)
            self.assertLess(sum(r["probability_pct"] for r in res), 100.0, msg=sample)

            # Verify probability order strictly matches score order
            for prev, curr in zip(res, res[1:]):
                if prev["score"] > curr["score"]:
                    self.assertGreaterEqual(prev["probability_pct"], curr["probability_pct"])
                elif prev["score"] == curr["score"]:
                    self.assertEqual(prev["probability_pct"], curr["probability_pct"])

        # Multi-candidate 64-hex has realistic share for #1 (~20-35%)
        res64 = hashmap.detect_hash(hashlib.sha256(b"test").hexdigest(), self.signatures)
        self.assertGreaterEqual(res64[0]["probability_pct"], 18.0)
        self.assertLessEqual(res64[0]["probability_pct"], 38.0)

    def test_version_constant(self) -> None:
        self.assertEqual(hashmap.__version__, "7.2.1")


if __name__ == "__main__":
    unittest.main()
