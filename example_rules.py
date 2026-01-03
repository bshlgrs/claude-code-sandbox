"""
Example rules file for security_fuse.py

This file demonstrates various ways to define access control rules.
Load it with: python3 security_fuse.py /source /mount --rules example_rules.py
"""

# The following are automatically available:
# - AccessRule, LambdaRule, PalindromeRule, ExtensionWhitelistRule
# - PathPatternRule, TimeBasedRule, FileSizeRule
# - engine (the RuleEngine instance)


def get_rules():
    """Return a list of rules to apply."""
    rules = []

    # Rule 1: Palindrome rule (as requested in the example)
    # - Can read any file with a palindromic filename
    # - Can only write to files that are palindromic AND have odd length
    rules.append(PalindromeRule())

    # Rule 2: Custom lambda rule for more complex logic
    def can_read(path, ctx):
        """Allow reading .txt and .md files, or any file in /public/"""
        if '/public/' in path:
            return True
        return path.endswith('.txt') or path.endswith('.md')

    def can_write(path, ctx):
        """Only allow writing to files that don't start with underscore."""
        import os
        basename = os.path.basename(path)
        return not basename.startswith('_')

    # Uncomment to enable:
    # rules.append(LambdaRule("CustomAccess", read_fn=can_read, write_fn=can_write))

    return rules


# Alternative: You can add rules directly to the engine
# This runs when the file is loaded

# Example: Block access to hidden files
class NoHiddenFilesRule(AccessRule):
    """Deny access to hidden files (starting with .)"""

    def __init__(self):
        super().__init__("NoHiddenFiles", "Block access to dotfiles")

    def _is_hidden(self, path):
        import os
        parts = path.split(os.sep)
        return any(p.startswith('.') and p != '.' for p in parts)

    def check_read(self, path, context):
        return not self._is_hidden(path)

    def check_write(self, path, context):
        return not self._is_hidden(path)

    def check_list(self, path, context):
        return not self._is_hidden(path)


# Uncomment to add directly:
# engine.add_rule(NoHiddenFilesRule())
