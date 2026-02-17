import bcrypt
import hashlib
import itertools
import string
import time


# Function to hash a password using SHA-256 which we learned in class
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# Function to hash a password using bcrypt
def hash_password_bcrypt(password: str) -> str:
    # salt gives it random data for hash to be unique everytime
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode(), salt)
    return hashed.decode()


# check if a password matches a given SHA-256 hash
def check_Hash(password, hashed):
    return hash_password(password) == hashed


# check if a password matches a given bcrypt hash
def check_bcrypt(password, hashed):
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except Exception:
        return False


def brute_force(hashed, hash_type='sha256', max_length=5):
    # accepts asci letter from a-z and A-Z and also digits
    # string.ascii_lowercase
    chars = string.ascii_letters + string.digits
    # time out is so we dont go on forever
    timeout = 60

    if hash_type == 'sha256':
        check_fn = check_Hash
    else:
        check_fn = check_bcrypt
    # start time so we dont go over the time out
    start_time = time.time()

    # Try passwords of length 1 up to max_length
    for length in range(1, max_length + 1):
        # Check if we have exceeded the time limit
        for guess in itertools.product(chars, repeat=length):
            # itertools.product gives you all possible combinations
            # (with repetition) of the given elements.
            # Check if we have exceeded the time limit
            if time.time() - start_time > timeout:
                print(f"Timed out after {timeout} seconds.")
                return False

            # Join the guessed characters into a password string
            guess_password = ''.join(guess)
            # Check if the guessed password matches the hash
            if check_fn(guess_password, hashed):
                return guess_password
            # if the guessed password hash matches
            # the orginal hash its the correct password guess.
    return False


password = input("Enter the password (max size 5): ").strip()

while len(password) == 0 or len(password) > 5:
    print("Invalid. Password must be 1 to 5 characters.")
    password = input("Enter the password (max size 5): ")

# Hash the password using SHA-256
hashed = hash_password(password)

print(f"hashed password for SHA-256: {hash_password(password)}")

print(f"Hashed password for bcrypt: {hash_password_bcrypt(password)}")

# brute-force crack the SHA-256 hashed password
result = brute_force(hashed, hash_type='sha256', max_length=5)


if result:
    print("Cracked (hash):", result)
else:
    print("Cracked (hash): Could not crack password")

# Hash the password using bcrypt
hashed_bcrypt = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
# brute-force crack the bcrypt hashed password
result = brute_force(hashed_bcrypt, hash_type='bcrypt', max_length=5)

if result:
    print("Cracked (bcrypt):", result)
else:
    print("Cracked (bcrypt): Could not crack password")
