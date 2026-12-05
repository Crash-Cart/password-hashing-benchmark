#!/usr/bin/env python3
import time
import hashlib  # MD5 and PBKDF2
import bcrypt
from argon2 import PasswordHasher
import os  # for urandom (generate salt)
import argparse  # organize args and variables
import json  # password hash storage

"""
This program will take input from a user including their username and password 
and a flag for either adding a new user and password, or verify if the password is correct.
-i/--input will add a user
-V/--verify will perform password verification.
-A is used for all verifications, regardless of user input. 
Author: Joseph Siena
LaGuardia Community College
Dr. Pal, MAC227 s.3057
Completed: 6/2/2026 
"""

# argparse definitions
parser = argparse.ArgumentParser(
    prog='hasher.py',
    description='Hash and verify passwords stored in a local json.',
    formatter_class=argparse.RawDescriptionHelpFormatter, # https://network.developer.nokia.com/static/sr/learn/pysros/latest/argparse.html
    epilog="""Example use: hasher.py --argon2 --user cool_user --input 'password123'

        NOTE:
            - Algorithm selection determines output to user (argon2, bcrypt, etc.).
            - Each Algorithm will be stored upon creation and storage of the password.
            - An argument for method, verification or input, and username are required. 

        Setup:
            pip install -r requirements.txt
        
        Run in a separate directory or in /tmp/ for easy file cleanup after demo!
        """
)
# algo selection
algorithm_group = parser.add_mutually_exclusive_group(required=True)
algorithm_group.add_argument('-a', '--argon2', action='store_true',
                             help='Hash or verify password with Argon2 algorithm.')  # Argon2
algorithm_group.add_argument('-b', '--bcrypt', action='store_true',
                             help='Hash or verify password with bcrypt algorithm.')  # bcrypt
algorithm_group.add_argument('-p', '--pbkdf2', action='store_true',
                             help='Hash or verify password with PBKDF2 algorithm.')  # PBKDF2
algorithm_group.add_argument('-m', '--md5', action='store_true',
                             help='Hash or verify password with md5 algorithm.')  # MD5
algorithm_group.add_argument('-A', '--all', action='store_true',
                             help='Hash or verify password with all available algorithms.')  # ALL

# verify or input
type_group = parser.add_mutually_exclusive_group(required=True)
type_group.add_argument(
    '-i', '--input', metavar='PASSWORD', help='Stores a new password')
type_group.add_argument(
    '-V', '--verify', metavar='PASSWORD', help='Verifies an existing password')

# User flag
parser.add_argument('-u', '--user', required=True,
                    type=str, metavar='USERNAME', help='username flag - required')


# Global Variable definitions
args = parser.parse_args()
uname = args.user
# Was getting errors without this if statement:
password = args.input if args.input else args.verify
salt = os.urandom(16).hex()
pH = PasswordHasher()


def main():

    # verify - checks all stored hashes for user
    if args.verify:
        verify_hash(uname, password, pH)
        return

    # hash and save in json
    if args.md5:
        hash_result, elapsed = time_wrapper(hash_md5, password, salt)
        print(f"MD5: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'md5', hash_result, salt)

    elif args.pbkdf2:
        hash_result, elapsed = time_wrapper(hash_pbkdf2, password, salt)
        print(f"PBKDF2: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'pbkdf2', hash_result, salt)

    elif args.bcrypt:
        (hash_result, salt_result), elapsed = time_wrapper(hash_bcrypt, password)
        print(f"bcrypt: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'bcrypt', hash_result, salt_result)

    elif args.argon2:
        (hash_result, salt_result), elapsed = time_wrapper(hash_argon2, password, pH)
        print(f"Argon2: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'argon2', hash_result, salt_result)

    elif args.all:
        hash_result, elapsed = time_wrapper(hash_md5, password, salt)
        print(f"MD5: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'md5', hash_result, salt)

        hash_result, elapsed = time_wrapper(hash_pbkdf2, password, salt)
        print(f"PBKDF2: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'pbkdf2', hash_result, salt)

        (hash_result, salt_result), elapsed = time_wrapper(hash_bcrypt, password)
        print(f"bcrypt: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'bcrypt', hash_result, salt_result)

        (hash_result, salt_result), elapsed = time_wrapper(hash_argon2, password, pH)
        print(f"Argon2: {hash_result} | Time: {elapsed:.6f}s")
        save_hash(uname, 'argon2', hash_result, salt_result)

    # # # # # # # # #
    #     FUNCS     #
    # # # # # # # # #

# file management - loads stored data if it exists or returns a blank dictionary
def load_stored():
    if os.path.isfile('./stored_hashes.json'):
        with open('./stored_hashes.json', 'r') as hf:
            return json.load(hf)
    else:
        return {}

# takes json dump and appends new data, then writes to file
def save_hash(uname, algorithm, hash_value, salt):
    hash_data = load_stored()
    if uname  not in hash_data:
        hash_data[uname] = {}
    hash_data[uname][algorithm] = {
            'hash': hash_value,
            'salt': salt
    }
    with open('./stored_hashes.json', 'w') as hf:
        json.dump(hash_data, hf, indent=4)


# wraps the called function to time process
def time_wrapper(f, *args):
    start = time.perf_counter()
    result = f(*args)
    end = time.perf_counter()
    return result, end - start 


def hash_argon2(password, salt):
    hashed = pH.hash(password) # PasswordHasher asked to hash the password
    salt = hashed.split('$')[4] # handles own salt creation, 
    # AI helped to keep the json structure - Claude.ai
    return hashed, salt


def hash_pbkdf2(password, salt):    
    dk = hashlib.pbkdf2_hmac(
            'sha256', # algo
            # pw and salt to bytes
            password.encode(),
            salt.encode(),
            600000 # iteration count per OWASP recs
    )
    return dk.hex()

def hash_bcrypt(password):
    salt = bcrypt.gensalt() # makes its own salt
    hashed = bcrypt.hashpw(password.encode(), salt) # hash the password
    return hashed.decode(), salt.decode() # decode bytes into strs


def hash_md5(password, salt):
    # cat password and salt, convert to bytes, return as hex str
    salted = (password + salt).encode()
    return hashlib.md5(salted).hexdigest()

def verify_hash(uname, password, pH=None):
    # read file for hashes
    hash_data = load_stored()
    
    #exception for missing username
    if uname not in hash_data:
        print(f"No stored hashes found for {uname}.")
        return

    # check password hashes
    for algorithm, data in hash_data[uname].items():
        stored_hash = data['hash']
        stored_salt = data['salt']

        if algorithm == 'md5':
            match = hash_md5(password, stored_salt) == stored_hash
        elif algorithm == 'pbkdf2':
            match = hash_pbkdf2(password, stored_salt) == stored_hash
        elif algorithm == 'bcrypt':
            match = bcrypt.checkpw(password.encode(), stored_hash.encode())
        elif algorithm == 'argon2':
            try:
                match = pH.verify(stored_hash, password)
            except:
                match = False

        print(f"{algorithm}: {'Password verified. Welcome back.' if match else 'Incorrect username and password.'}")

# calls:
# time_wrapper(argon2)
if __name__ == '__main__':
    main()
