import unittest

from greeting import greet


class GreetingTests(unittest.TestCase):
    def test_name(self) -> None:
        self.assertEqual(greet("Ada"), "Hello, Ada.")

    def test_empty_name(self) -> None:
        with self.assertRaises(ValueError):
            greet("")


if __name__ == "__main__":
    unittest.main()
