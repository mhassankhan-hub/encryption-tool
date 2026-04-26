from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import base64
import os
import secrets
import string
import json
import logging
from datetime import datetime

# Setup logging
logging.basicConfig(
    filename='encryption_tool.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

def generate_key(password, salt):
    """Generate encryption key from password and salt using PBKDF2"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def generate_strong_password(length=16):
    """Generate a random strong password"""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    password = ''.join(secrets.choice(alphabet) for _ in range(length))
    return password

def get_file_size_mb(filepath):
    """Get file size in megabytes"""
    return os.path.getsize(filepath) / (1024 * 1024)

def display_file_content(filename):
    """Display the content of a decrypted file"""
    print("\n" + "="*60)
    print(f"[*] DECRYPTED FILE CONTENT: {filename}")
    print("="*60)
    
    try:
        # Read file as bytes
        with open(filename, 'rb') as f:
            content_bytes = f.read()
        
        # Try to decode as text
        try:
            content_text = content_bytes.decode('utf-8')
            # Check if it's mostly printable text
            printable_ratio = sum(1 for c in content_text if c.isprintable() or c in '\n\r\t') / max(len(content_text), 1)
            if printable_ratio > 0.9:  # 90% printable = text file
                print(content_text)
                print("="*60)
                return
        except:
            pass
        
        # Show hex preview for binary files
        print("[Binary file detected]")
        print("\nHex preview (first 64 bytes):")
        print(' '.join(f'{b:02x}' for b in content_bytes[:64]))
        print("\nText preview (printable characters only):")
        text_preview = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in content_bytes[:64])
        print(text_preview)
        print(f"\nTotal size: {len(content_bytes)} bytes ({len(content_bytes)/1024:.2f} KB)")
        
    except Exception as e:
        print(f"[Error reading file: {e}]")
    
    print("="*60)

def encrypt_file(filename, password):
    """Encrypt a file with the given password"""
    try:
        if not os.path.exists(filename):
            print(f"[ERROR] File '{filename}' not found!")
            logging.error(f"File not found: {filename}")
            return False
        
        file_size_mb = get_file_size_mb(filename)
        print(f"[*] Original file size: {file_size_mb:.2f} MB")
        
        if file_size_mb > 100:
            print(f"[WARNING] Large file detected. This may take a while...")
        
        print("[*] Encrypting...", end="", flush=True)
        salt = os.urandom(16)
        key = generate_key(password, salt)
        f = Fernet(key)
        
        with open(filename, "rb") as file:
            data = file.read()
        
        encrypted_data = f.encrypt(data)
        
        output_filename = filename + ".enc"
        with open(output_filename, "wb") as file:
            file.write(salt + encrypted_data)
        
        metadata = {
            "original_name": filename,
            "encrypted_date": datetime.now().isoformat(),
            "original_size": len(data),
            "encrypted_size": len(encrypted_data)
        }
        
        with open(filename + ".meta", "w") as meta_file:
            json.dump(metadata, meta_file, indent=2)
        
        print(f"\r[SUCCESS] File encrypted successfully!")
        print(f"    |-- Saved as: {output_filename}")
        print(f"    |-- Encrypted size: {len(encrypted_data):,} bytes")
        print(f"    |-- Metadata saved: {filename}.meta")
        
        logging.info(f"File encrypted: {filename} -> {output_filename}")
        return True
        
    except Exception as e:
        print(f"\r[ERROR] Encryption failed: {e}")
        logging.error(f"Encryption failed for {filename}: {e}")
        return False

def decrypt_file(filename, password):
    """Decrypt a file with the given password"""
    try:
        if not os.path.exists(filename):
            print(f"[ERROR] File '{filename}' not found!")
            logging.error(f"File not found: {filename}")
            return False
        
        file_size = os.path.getsize(filename)
        if file_size < 17:
            print("[ERROR] File is too small to be a valid encrypted file!")
            logging.error(f"File too small: {filename}")
            return False
        
        print("[*] Decrypting...", end="", flush=True)
        
        with open(filename, "rb") as file:
            data = file.read()
        
        salt = data[:16]
        encrypted_data = data[16:]
        
        key = generate_key(password, salt)
        f = Fernet(key)
        
        decrypted_data = f.decrypt(encrypted_data)
        
        if filename.endswith('.enc'):
            new_filename = filename[:-4] + "_decrypted"
        else:
            new_filename = filename + "_decrypted"
        
        base_name = filename.replace('.enc', '')
        meta_file = base_name + '.meta'
        if os.path.exists(meta_file):
            with open(meta_file, 'r') as mf:
                metadata = json.load(mf)
                original_name = metadata.get('original_name', '')
                if original_name:
                    name_parts = original_name.rsplit('.', 1)
                    if len(name_parts) == 2:
                        new_filename = f"{name_parts[0]}_decrypted.{name_parts[1]}"
                    else:
                        new_filename = f"{original_name}_decrypted"
        
        with open(new_filename, "wb") as file:
            file.write(decrypted_data)
        
        print(f"\r[SUCCESS] File decrypted successfully!")
        print(f"    |-- Saved as: {new_filename}")
        print(f"    |-- Original size: {len(decrypted_data):,} bytes")
        
        # Automatically display the decrypted content
        display_file_content(new_filename)
        
        logging.info(f"File decrypted: {filename} -> {new_filename}")
        return True
        
    except Exception as e:
        if "InvalidToken" in str(e):
            print(f"\r[ERROR] Wrong password or corrupted file!")
            logging.warning(f"Invalid password attempt for {filename}")
        else:
            print(f"\r[ERROR] Decryption failed: {e}")
            logging.error(f"Decryption failed for {filename}: {e}")
        return False

def batch_encrypt():
    """Encrypt multiple files with the same password"""
    print("\n" + "="*50)
    print("BATCH ENCRYPTION MODE")
    print("="*50)
    
    files_input = input("Enter file names (comma-separated): ").strip()
    
    if not files_input:
        print("[ERROR] No files specified!")
        return
    
    files = [f.strip() for f in files_input.split(',')]
    
    print(f"\nFiles to encrypt ({len(files)}):")
    for i, file in enumerate(files, 1):
        exists = "[OK]" if os.path.exists(file) else "[MISSING]"
        print(f"  {i}. {exists} {file}")
    
    confirm = input("\nProceed with encryption? (y/n): ").lower()
    if confirm != 'y':
        print("Cancelled.")
        return
    
    password = input("Enter password: ")
    confirm_password = input("Confirm password: ")
    
    if password != confirm_password:
        print("[ERROR] Passwords don't match!")
        return
    
    print(f"\n[*] Starting batch encryption...")
    success_count = 0
    
    for file in files:
        if os.path.exists(file):
            print(f"\n[*] Processing: {file}")
            if encrypt_file(file, password):
                success_count += 1
        else:
            print(f"[WARNING] Skipping non-existent file: {file}")
    
    print(f"\n[SUCCESS] Batch encryption complete: {success_count}/{len(files)} files encrypted successfully!")

def batch_decrypt():
    """Decrypt multiple files with the same password"""
    print("\n" + "="*50)
    print("BATCH DECRYPTION MODE")
    print("="*50)
    
    files_input = input("Enter encrypted file names (comma-separated): ").strip()
    
    if not files_input:
        print("[ERROR] No files specified!")
        return
    
    files = [f.strip() for f in files_input.split(',')]
    
    print(f"\nFiles to decrypt ({len(files)}):")
    for i, file in enumerate(files, 1):
        exists = "[OK]" if os.path.exists(file) else "[MISSING]"
        print(f"  {i}. {exists} {file}")
    
    password = input("\nEnter password: ")
    
    print(f"\n[*] Starting batch decryption...")
    success_count = 0
    
    for file in files:
        if os.path.exists(file):
            print(f"\n[*] Processing: {file}")
            if decrypt_file(file, password):
                success_count += 1
        else:
            print(f"[WARNING] Skipping non-existent file: {file}")
    
    print(f"\n[SUCCESS] Batch decryption complete: {success_count}/{len(files)} files decrypted successfully!")

def show_file_info():
    """Display information about an encrypted file"""
    filename = input("Enter encrypted file name: ").strip()
    
    if not os.path.exists(filename):
        print(f"[ERROR] File '{filename}' not found!")
        return
    
    file_size = os.path.getsize(filename)
    print(f"\n[*] File: {filename}")
    print(f"    |-- Size: {file_size:,} bytes ({file_size/(1024*1024):.2f} MB)")
    
    base_name = filename.replace('.enc', '')
    meta_file = base_name + '.meta'
    
    if os.path.exists(meta_file):
        print(f"\n[*] Metadata found:")
        with open(meta_file, 'r') as mf:
            metadata = json.load(mf)
            for key, value in metadata.items():
                print(f"    |-- {key}: {value}")
    else:
        print("\n[INFO] No metadata file found")

def password_generator_menu():
    """Password generator menu"""
    print("\n" + "="*50)
    print("PASSWORD GENERATOR")
    print("="*50)
    
    try:
        length = int(input("Enter password length (default 16): ") or "16")
        if length < 8:
            print("[WARNING] Short passwords are less secure!")
    except ValueError:
        length = 16
        print(f"Using default length: 16")
    
    try:
        count = int(input("How many passwords to generate? (default 1): ") or "1")
    except ValueError:
        count = 1
    
    print(f"\n[*] Generated Password(s):")
    print("-" * 40)
    
    passwords = []
    for i in range(count):
        password = generate_strong_password(length)
        passwords.append(password)
        print(f"{i+1}. {password}")
    
    print("-" * 40)
    
    save = input("\nSave passwords to file? (y/n): ").lower()
    if save == 'y':
        filename = f"passwords_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(filename, 'w') as f:
            f.write("Generated Passwords\n")
            f.write("=" * 50 + "\n")
            for i, pwd in enumerate(passwords, 1):
                f.write(f"{i}. {pwd}\n")
        print(f"[SUCCESS] Passwords saved to: {filename}")
        print("[WARNING] Remember to store this file securely or delete it after use!")

def display_banner():
    """Display application banner"""
    banner = """
+--------------------------------------------------+
|                                                  |
|     SECURE FILE ENCRYPTION / DECRYPTION TOOL     |
|                                                  |
|        AES-128 * PBKDF2 * SHA-256 * Fernet       |
|                                                  |
+--------------------------------------------------+
    """
    print(banner)

def main():
    """Main application menu"""
    display_banner()
    
    while True:
        print("\n" + "="*50)
        print("MAIN MENU")
        print("="*50)
        print("1. Encrypt File")
        print("2. Decrypt File (Auto-display content)")
        print("3. Batch Encrypt Files")
        print("4. Batch Decrypt Files")
        print("5. Generate Strong Password")
        print("6. View Encrypted File Info")
        print("7. Exit")
        print("="*50)
        
        choice = input("\nEnter your choice (1-7): ").strip()
        
        if choice == "1":
            file = input("\nEnter file name to encrypt: ").strip()
            if not file:
                print("[ERROR] No file specified!")
                continue
                
            password = input("Enter password: ")
            confirm_password = input("Confirm password: ")
            
            if password != confirm_password:
                print("[ERROR] Passwords don't match!")
                continue
            
            if len(password) < 6:
                print("[WARNING] Short password detected!")
                proceed = input("Continue anyway? (y/n): ").lower()
                if proceed != 'y':
                    continue
            
            encrypt_file(file, password)
        
        elif choice == "2":
            file = input("\nEnter encrypted file name: ").strip()
            if not file:
                print("[ERROR] No file specified!")
                continue
                
            password = input("Enter password: ")
            decrypt_file(file, password)
        
        elif choice == "3":
            batch_encrypt()
        
        elif choice == "4":
            batch_decrypt()
        
        elif choice == "5":
            password_generator_menu()
        
        elif choice == "6":
            show_file_info()
        
        elif choice == "7":
            print("\n[*] Thank you for using the Encryption Tool!")
            print("[*] Stay secure!\n")
            break
        
        else:
            print("[ERROR] Invalid choice! Please enter a number between 1 and 7.")
        
        input("\nPress Enter to continue...")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Program interrupted. Goodbye!\n")
    except Exception as e:
        print(f"\n[CRITICAL ERROR] Unexpected error: {e}")
        logging.critical(f"Critical error: {e}")
