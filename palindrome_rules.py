"""
Palindrome-based access control rules.

- You can read any file that has a palindromic filename
- You can only write to files that are both palindromic and have odd length
"""

import os


class StrictPalindromeRule(AccessRule):
    """
    Palindrome-based access control:
    - READ: filename must be a palindrome
    - WRITE: filename must be a palindrome AND have odd length
    """

    def __init__(self):
        super().__init__(
            "StrictPalindrome",
            "Read=palindrome, Write=palindrome+odd length"
        )

    def _get_name(self, path):
        """Get the filename without extension."""
        basename = os.path.basename(path)
        name, _ = os.path.splitext(basename)
        return name.lower()

    def _is_palindrome(self, name):
        """Check if string is a palindrome."""
        return name == name[::-1] and len(name) > 0

    def check_read(self, path, context):
        name = self._get_name(path)
        if not name:  # Root or no name
            return True
        result = self._is_palindrome(name)
        if not result:
            print(f"  READ DENIED: '{name}' is not a palindrome")
        return result

    def check_write(self, path, context):
        name = self._get_name(path)
        if not name:
            return True

        is_palin = self._is_palindrome(name)
        is_odd = len(name) % 2 == 1

        if not is_palin:
            print(f"  WRITE DENIED: '{name}' is not a palindrome")
            return False
        if not is_odd:
            print(f"  WRITE DENIED: '{name}' is palindrome but length {len(name)} is even")
            return False

        return True

    def check_create(self, path, context):
        # Same rules as write
        return self.check_write(path, context)


def get_rules():
    return [StrictPalindromeRule()]
