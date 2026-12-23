import re
import unittest
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"


class ImageTests(unittest.TestCase):
    def test_copied_files_are_readable_by_the_unprivileged_user(self):
        copies = re.findall(r"^COPY .*$", DOCKERFILE.read_text(), re.MULTILINE)
        self.assertTrue(copies)
        for line in copies:
            self.assertRegex(line, r"--chmod=0?755\b")


if __name__ == "__main__":
    unittest.main()
