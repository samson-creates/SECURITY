import hashlib
import os
import string


MAX_LOGIN_FAILURES = 3
MIN_PASSWORD_LENGTH = 8


def generate_salted_hash(plain_text):
    """Produce a salted SHA-256 digest and return (salt_hex, digest_hex)."""
    random_salt = os.urandom(32)
    combined = random_salt + plain_text.encode("utf-8")
    digest = hashlib.sha256(combined).hexdigest()
    return random_salt.hex(), digest


def verify_salted_hash(plain_text, salt_hex, stored_digest):
    """Check if a plain-text value matches a previously stored salted hash."""
    salt_bytes = bytes.fromhex(salt_hex)
    combined = salt_bytes + plain_text.encode("utf-8")
    return hashlib.sha256(combined).hexdigest() == stored_digest


def check_password_rules(candidate):
    """
    Evaluate whether a candidate password satisfies all security rules.
    Returns a tuple (passed: bool, reason: str).
    """
    if len(candidate) < MIN_PASSWORD_LENGTH:
        return False, f"Must be at least {MIN_PASSWORD_LENGTH} characters."

    has_upper = any(ch in string.ascii_uppercase for ch in candidate)
    has_lower = any(ch in string.ascii_lowercase for ch in candidate)
    has_digit = any(ch in string.digits for ch in candidate)
    has_symbol = any(ch in string.punctuation for ch in candidate)

    if not has_upper:
        return False, "Must include at least one uppercase letter."
    if not has_lower:
        return False, "Must include at least one lowercase letter."
    if not has_digit:
        return False, "Must include at least one digit."
    if not has_symbol:
        return False, "Must include at least one special character."

    return True, "Meets all requirements."


class AccountRecord:
    """Holds a single user's credentials in a secure form."""

    def __init__(self, name, salt, digest):
        self.name = name
        self.salt = salt
        self.digest = digest
        self.is_locked = False
        self.consecutive_failures = 0

    def record_failed_attempt(self):
        """Increment failure counter; lock the account if threshold reached."""
        self.consecutive_failures += 1
        if self.consecutive_failures >= MAX_LOGIN_FAILURES:
            self.is_locked = True

    def reset_failures(self):
        """Clear the failure counter after a successful login."""
        self.consecutive_failures = 0


class CredentialManager:
    """Manages the full lifecycle of user accounts: signup, signin, lockout."""

    def __init__(self):
        self.accounts = {}

    def signup(self):
        """Interactive account creation with password policy enforcement."""
        chosen_name = input("Choose a username: ").strip()

        if not chosen_name:
            print(">> Username cannot be blank.")
            return

        if chosen_name in self.accounts:
            print(">> That username is already taken.")
            return

        chosen_pass = input("Choose a password: ").strip()
        passed, reason = check_password_rules(chosen_pass)

        if not passed:
            print(f">> Password rejected: {reason}")
            return

        salt, digest = generate_salted_hash(chosen_pass)
        self.accounts[chosen_name] = AccountRecord(chosen_name, salt, digest)
        print(">> Account created successfully.")

    def signin(self):
        """Interactive login with lockout enforcement."""
        if not self.accounts:
            print(">> No accounts exist yet. Please sign up first.")
            return

        entered_name = input("Username: ").strip()
        entered_pass = input("Password: ").strip()

        record = self.accounts.get(entered_name)

        if record is None:
            print(">> Login denied. Credentials do not match.")
            return

        if record.is_locked:
            print(">> This account is locked due to repeated failed attempts.")
            return

        credentials_match = verify_salted_hash(
            entered_pass, record.salt, record.digest
        )

        if credentials_match:
            record.reset_failures()
            print(">> Login successful. Welcome back.")
        else:
            record.record_failed_attempt()
            remaining = MAX_LOGIN_FAILURES - record.consecutive_failures
            if record.is_locked:
                print(">> Login denied. Account is now locked.")
            else:
                print(f">> Login denied. {remaining} attempt(s) remaining.")


def run():
    """Entry point: display menu and route user actions."""
    manager = CredentialManager()

    menu = (
        "\n--- Credential Manager ---\n"
        "  [1] Sign Up\n"
        "  [2] Sign In\n"
        "  [3] Quit\n"
    )

    while True:
        print(menu)
        selection = input("Enter choice: ").strip()

        if selection == "1":
            manager.signup()
        elif selection == "2":
            manager.signin()
        elif selection == "3":
            print("Goodbye.")
            break
        else:
            print(">> Unrecognized option. Please try again.")


if __name__ == "__main__":
    run()