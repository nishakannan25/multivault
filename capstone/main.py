import sys
import getpass
import time
from module1_kdf import MasterKeyGenerator
from module2_encryption import SecureEncryptionModule
from module3_storage import VaultStorageModule

def main():
    print("==================================================")
    print(" Multilayer Vault with Multi-Layer Encryption ")
    print("==================================================")
    
    storage = VaultStorageModule("capstone_vault.db")
    
    while True:
        print("\n=== Main Menu ===")
        print("1. Store New Credential")
        print("2. Retrieve Credential")
        print("3. List Vault Contents")
        print("4. Exit")
        choice = input("Select an option: ")
        
        if choice == '1':
            website = input("Enter Website: ")
            username = input("Enter Username: ")
            password = getpass.getpass("Enter Password to store: ")
            master_pass = getpass.getpass("Enter Master Password: ")
            
            print("\n[Module 1] Deriving dynamic key from master password...")
            time.sleep(0.5)
            key, salt = MasterKeyGenerator.generate_key(master_pass)
            
            print("[Module 2] Splitting the key using Shamir Secret Sharing (2-of-3)...")
            time.sleep(0.5)
            shares = SecureEncryptionModule.split_encryption_key(key, threshold=2, total_shares=3)
            
            print("[Module 2] Encrypting credential with XChaCha20-Poly1305...")
            time.sleep(0.5)
            nonce, ciphertext, mac = SecureEncryptionModule.encrypt_credential(key, password)
            
            print("[Module 3] Storing ciphertext in secure vault and distributing shares...")
            time.sleep(0.5)
            cred_id = storage.store_encrypted_credential(website, username, nonce, ciphertext, mac, salt, shares)
            
            print(f"\n✅ Credential saved securely! (Vault ID: {cred_id})")
            
        elif choice == '2':
            contents = storage.get_all_credentials_metadata()
            if not contents:
                print("Vault is empty. Store a credential first.")
                continue
                
            cred_id_str = input("\nEnter Credential ID to retrieve: ")
            if not cred_id_str.isdigit():
                print("Invalid ID format.")
                continue
            
            cred_id = int(cred_id_str)
            record = storage.get_credential_record(cred_id)
            
            if not record:
                print("Credential not found.")
                continue
                
            print(f"\nRetrieving '{record['website']}' for user '{record['username']}'...")
            master_pass = getpass.getpass("Enter Master Password for decryption validation: ")
            
            print("\n[Module 1] Verifying Master Password...")
            time.sleep(0.5)
            attempted_key, _ = MasterKeyGenerator.generate_key(master_pass, record['salt'])
            
            print("[Module 3] Fetching 2 distinct secret shares from the database...")
            time.sleep(0.5)
            retrieved_shares = storage.get_shares_for_credential(cred_id, limit=2)
            
            print("[Module 2] Reconstructing encryption key from Shamir Shares...")
            time.sleep(0.5)
            reconstructed_key = SecureEncryptionModule.reconstruct_encryption_key(retrieved_shares)
            
            if attempted_key != reconstructed_key:
                print("\n❌ Access Denied! Master Password validation failed.")
                continue
                
            print("[Module 2] Authenticating & Decrypting XChaCha20-Poly1305 ciphertext...")
            time.sleep(0.5)
            try:
                plaintext = SecureEncryptionModule.decrypt_credential(
                    reconstructed_key, 
                    record['nonce'], 
                    record['ciphertext'], 
                    record['mac']
                )
                print(f"\n✅ Access Granted! Decrypted Password: {plaintext}")
            except ValueError:
                print("\n❌ Decryption/Authentication failed. Integrity check error.")
                
        elif choice == '3':
            contents = storage.get_all_credentials_metadata()
            print("\n--- Vault Directory ---")
            for item in contents:
                print(f"ID: {item['id']} | {item['website']} ({item['username']})")
            print("-----------------------")
            
        elif choice == '4':
            print("Exiting Multilayer Vault... Goodbye!")
            sys.exit(0)
        else:
            print("Invalid Option.")

if __name__ == "__main__":
    main()
