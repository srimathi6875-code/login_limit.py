import time
from collections import defaultdict

class LoginAttemptController:
    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 300):
        """
        :param max_attempts: Allowed failed attempts before lockout.
        :param lockout_seconds: Duration of the lockout (default: 5 minutes).
        """
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        # Stores timestamps of failed attempts per user/IP
        self.failed_attempts = defaultdict(list)
        # Stores lockout expiration timestamps
        self.locked_until = {}

    def is_locked(self, identifier: str) -> tuple[bool, int]:
        """Checks if an identifier (username or IP) is currently locked."""
        current_time = time.time()
        if identifier in self.locked_until:
            remaining = int(self.locked_until[identifier] - current_time)
            if remaining > 0:
                return True, remaining
            else:
                # Lockout expired; reset tracking
                del self.locked_until[identifier]
                self.failed_attempts[identifier].clear()
        return False, 0

    def record_failure(self, identifier: str) -> str:
        """Logs a failed login attempt and triggers lockout if threshold is met."""
        locked, remaining = self.is_locked(identifier)
        if locked:
            return f"Account locked. Try again in {remaining} seconds."

        current_time = time.time()
        # Keep only attempts within the active lockout window
        window_start = current_time - self.lockout_seconds
        self.failed_attempts[identifier] = [
            t for t in self.failed_attempts[identifier] if t > window_start
        ]

        self.failed_attempts[identifier].append(current_time)
        attempts_used = len(self.failed_attempts[identifier])

        if attempts_used >= self.max_attempts:
            self.locked_until[identifier] = current_time + self.lockout_seconds
            return f"Too many failed attempts. Locked for {self.lockout_seconds // 60} minutes."

        attempts_left = self.max_attempts - attempts_used
        return f"Invalid credentials. {attempts_left} attempt(s) remaining."

    def record_success(self, identifier: str) -> None:
        """Clears failed attempt history upon a successful login."""
        self.failed_attempts.pop(identifier, None)
        self.locked_until.pop(identifier, None)


# --- Example Usage ---
if __name__ == "__main__":
    limiter = LoginAttemptController(max_attempts=3, lockout_seconds=60)
    user = "srimathi@example.com"

    # Simulate 3 failed logins
    for i in range(4):
        locked, wait_time = limiter.is_locked(user)
        if locked:
            print(f"Attempt {i+1}: Blocked! Wait {wait_time}s.")
        else:
            # Simulating wrong password check
            print(f"Attempt {i+1}:", limiter.record_failure(user))
