"""
CST1510 – Week 7: Secure Authentication System
auth.py
"""

import bcrypt
import os

# File where user data will be stored
USER_DATA_FILE = "users.txt"


# --------------------------------------------------------
# Core Security Functions
# --------------------------------------------------------
def hash_password(plain_text_password: str) -> str:
    """
    Hashes a password using bcrypt with automatic salt generation.

    Args:
        plain_text_password (str): The plaintext password to hash

    Returns:
        str: The hashed password as a UTF-8 string
    """
    # bcrypt works with bytes, so we encode the string
    password_bytes = plain_text_password.encode("utf-8")

    # Generate salt
    salt = bcrypt.gensalt()

    # Hash the password with the salt
    hashed_bytes = bcrypt.hashpw(password_bytes, salt)

    # Store as a UTF-8 string (for saving to text file)
    return hashed_bytes.decode("utf-8")


def verify_password(plain_text_password: str, hashed_password: str) -> bool:
    """
    Verifies a plaintext password against a stored bcrypt hash.

    Args:
        plain_text_password (str): The password to verify
        hashed_password (str): The stored hash to check against

    Returns:
        bool: True if the password matches, False otherwise
    """
    # Encode both for bcrypt.checkpw
    password_bytes = plain_text_password.encode("utf-8")
    hash_bytes = hashed_password.encode("utf-8")

    # bcrypt.checkpw extracts the salt from the hash and does the comparison
    return bcrypt.checkpw(password_bytes, hash_bytes)


# --------------------------------------------------------
# User Management (File-based)
# --------------------------------------------------------
def user_exists(username: str) -> bool:
    """
    Checks if a username already exists in the user database.

    Args:
        username (str): The username to check

    Returns:
        bool: True if the user exists, False otherwise
    """
    # If file does not exist: no users yet
    if not os.path.exists(USER_DATA_FILE):
        return False

    with open(USER_DATA_FILE, "r", encoding="utf-8") as file:
        for line in file:
            # Expect format: username,hashed_password
            line = line.strip()
            if not line:
                continue
            parts = line.split(",")
            stored_username = parts[0]
            if stored_username == username:
                return True

    return False


def register_user(username: str, password: str) -> bool:
    """
    Registers a new user by hashing their password and storing credentials.

    Args:
        username (str): The username for the new account
        password (str): The plaintext password to hash and store

    Returns:
        bool: True if registration successful, False if username already exists
    """
    # Check if username already exists
    if user_exists(username):
        print(f"Error: Username '{username}' already exists.")
        return False

    # Hash the password
    hashed = hash_password(password)

    # Append to file as: username,hashed_password
    with open(USER_DATA_FILE, "a", encoding="utf-8") as file:
        file.write(f"{username},{hashed}\n")

    print(f"Success: User '{username}' registered successfully!")
    return True


def login_user(username: str, password: str) -> bool:
    """
    Authenticates a user by verifying their username and password.

    Args:
        username (str): The username to authenticate
        password (str): The plaintext password to verify

    Returns:
        bool: True if authentication successful, False otherwise
    """
    # Handle the case where no users are registered yet
    if not os.path.exists(USER_DATA_FILE):
        print("Error: No users registered yet.")
        return False

    with open(USER_DATA_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            parts = line.split(",")
            if len(parts) < 2:
                continue  # skip malformed lines

            stored_username, stored_hash = parts[0], parts[1]

            if stored_username == username:
                # Username matches; now verify password
                if verify_password(password, stored_hash):
                    print(f"Success: Welcome, {username}!")
                    return True
                else:
                    print("Error: Invalid password.")
                    return False

    # If we reach here, the username was not found
    print("Error: Username not found.")
    return False


# --------------------------------------------------------
# Input Validation Helpers
# --------------------------------------------------------
def validate_username(username: str):
    """
    Validates username format.

    Args:
        username (str): The username to validate

    Returns:
        tuple: (bool, str) - (is_valid, error_message)
    """
    if not username:
        return False, "Username cannot be empty."

    if not username.isalnum():
        return False, "Username must be alphanumeric (letters and numbers only)."

    if len(username) < 3 or len(username) > 20:
        return False, "Username must be between 3 and 20 characters long."

    return True, ""


def validate_password(password: str):
    """
    Validates password strength.

    Args:
        password (str): The password to validate

    Returns:
        tuple: (bool, str) - (is_valid, error_message)
    """
    if not password:
        return False, "Password cannot be empty."

    if len(password) < 6:
        return False, "Password must be at least 6 characters long."

    if len(password) > 50:
        return False, "Password must be at most 50 characters long."

    # At least one digit
    if not any(ch.isdigit() for ch in password):
        return False, "Password must contain at least one digit."

    # At least one letter
    if not any(ch.isalpha() for ch in password):
        return False, "Password must contain at least one letter."

    return True, ""


# --------------------------------------------------------
# Menu / Main Program
# --------------------------------------------------------
def display_menu():
    """Displays the main menu options."""
    print("\n" + "=" * 50)
    print(" MULTI-DOMAIN INTELLIGENCE PLATFORM")
    print(" Secure Authentication System")
    print("=" * 50)
    print("\n[1] Register a new user")
    print("[2] Login")
    print("[3] Exit")
    print("-" * 50)


def main():
    """Main program loop."""
    print("\nWelcome to the Week 7 Authentication System!")

    while True:
        display_menu()
        choice = input("\nPlease select an option (1-3): ").strip()

        if choice == "1":
            # Registration flow
            print("\n--- USER REGISTRATION ---")
            username = input("Enter a username: ").strip()

            # Validate username
            is_valid, error_msg = validate_username(username)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            password = input("Enter a password: ").strip()

            # Validate password
            is_valid, error_msg = validate_password(password)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            # Confirm password
            password_confirm = input("Confirm password: ").strip()
            if password != password_confirm:
                print("Error: Passwords do not match.")
                continue

            # Register the user
            register_user(username, password)

        elif choice == "2":
            # Login flow
            print("\n--- USER LOGIN ---")
            username = input("Enter your username: ").strip()
            password = input("Enter your password: ").strip()

            # Attempt login
            if login_user(username, password):
                print("\nYou are now logged in.")
                print("(In a real application, this is where you would "
                      "access the protected system features.)")

                input("\nPress Enter to return to main menu...")

        elif choice == "3":
            # Exit
            print("\nThank you for using the authentication system.")
            print("Exiting...")
            break

        else:
            print("\nError: Invalid option. Please select 1, 2, or 3.")


if __name__ == "__main__":
    main()


