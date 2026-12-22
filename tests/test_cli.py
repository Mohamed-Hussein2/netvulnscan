import contextlib
import io
import unittest

from netvulnscan.cli import build_parser


class OptionValidationTests(unittest.TestCase):
    def test_rejects_non_positive_timeout_and_workers(self):
        for option, value in [("-t", "0"), ("-t", "-1"), ("-t", "nan"),
                              ("-t", "inf"), ("-w", "0"), ("-w", "-5"), ("-w", "abc")]:
            with self.subTest(option=option, value=value):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        build_parser().parse_args(["127.0.0.1", option, value])
                self.assertEqual(ctx.exception.code, 2)

    def test_accepts_positive_values(self):
        args = build_parser().parse_args(["127.0.0.1", "-t", "0.5", "-w", "1"])
        self.assertEqual((args.timeout, args.workers), (0.5, 1))


if __name__ == "__main__":
    unittest.main()
