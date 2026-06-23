import os
import sys
import psycopg2
from dotenv import load_dotenv

load_dotenv()

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = os.getenv("DB_PORT", "5432")
DB_NAME = os.getenv("DB_NAME", "qw3rty_prod")
DB_USER = os.getenv("DB_USER", "qw3rty_admin")
DB_PASSWORD = os.getenv("DB_PASSWORD", "super_secure_pass_2026")

def run_tests():
    print("Connecting to PostgreSQL...")
    conn = psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        database=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD
    )
    cur = conn.cursor()
    
    try:
        # Clear existing test user if any
        cur.execute("DELETE FROM users WHERE email = 'test_auth@qw3rty.ai';")
        conn.commit()
        
        # Test 1: User Registration
        print("\n--- Test 1: User Registration ---")
        cur.execute("""
            SELECT register_user(
                'test_auth@qw3rty.ai',
                'test_auth_user',
                'SuperSecurePassword123!',
                'Test Authentication'
            );
        """)
        user_id = cur.fetchone()[0]
        conn.commit()
        print(f"Registered User successfully. ID: {user_id}")
        
        # Test 2: Successful Credentials Verification
        print("\n--- Test 2: Successful Credentials Verification ---")
        cur.execute("""
            SELECT * FROM authenticate_user_credentials(
                'test_auth_user',
                'SuperSecurePassword123!'
            );
        """)
        res = cur.fetchone()
        print(f"Auth Result: {res}")
        assert res[0] == user_id, "User ID mismatch on success auth"
        assert res[6] == 'success', "Auth status should be success"
        assert res[5] is False, "MFA should not be enabled yet"
        
        # Test 3: Failed Credentials Verification & Lockout Logic
        print("\n--- Test 3: Failed Credentials Verification (Lockout) ---")
        # Try 4 wrong passwords
        for i in range(4):
            cur.execute("""
                SELECT status FROM authenticate_user_credentials(
                    'test_auth_user',
                    'WrongPassword!'
                );
            """)
            status = cur.fetchone()[0]
            print(f"Attempt {i+1} status: {status}")
            assert status == 'invalid_credentials', "Expected invalid_credentials"
            conn.commit()
            
        # 5th wrong password should trigger lockout
        cur.execute("""
            SELECT status, locked_until_time FROM authenticate_user_credentials(
                'test_auth_user',
                'WrongPassword!'
            );
        """)
        status, locked_until = cur.fetchone()
        print(f"Attempt 5 status: {status}, Locked until: {locked_until}")
        assert status == 'invalid_credentials', "Expected invalid_credentials"
        assert locked_until is not None, "Expected locked_until_time to be set"
        conn.commit()
        
        # 6th attempt should return 'locked' status
        cur.execute("""
            SELECT status FROM authenticate_user_credentials(
                'test_auth_user',
                'SuperSecurePassword123!'
            );
        """)
        status = cur.fetchone()[0]
        print(f"Locked account status check: {status}")
        assert status == 'locked', "Expected account to be locked"
        conn.commit()
        
        # Reset failed attempts manually to continue other tests
        cur.execute("""
            UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = %s;
        """, (user_id,))
        conn.commit()
        
        # Test 4: Verification Code (OTP) Creation & Verification
        print("\n--- Test 4: Verification Code (OTP) Creation & Verification ---")
        cur.execute("""
            SELECT create_verification_code(%s, 'mfa_sms', 5);
        """, (user_id,))
        raw_code = cur.fetchone()[0]
        conn.commit()
        print(f"Created verification code: {raw_code}")
        
        cur.execute("""
            SELECT verify_verification_code(%s, 'mfa_sms', %s);
        """, (user_id, raw_code))
        is_valid = cur.fetchone()[0]
        conn.commit()
        print(f"Verification of correct code: {is_valid}")
        assert is_valid is True, "Correct code validation failed"
        
        # Verify same code again (should be marked as used)
        cur.execute("""
            SELECT verify_verification_code(%s, 'mfa_sms', %s);
        """, (user_id, raw_code))
        is_valid = cur.fetchone()[0]
        conn.commit()
        print(f"Re-verification of used code: {is_valid}")
        assert is_valid is False, "Used code validation succeeded but should fail"
        
        # Test 5: TOTP MFA Registration & Secret Vault Encryption/Decryption
        print("\n--- Test 5: TOTP MFA Registration & Vault Encryption ---")
        vault_key = "system_master_secret_2026"
        totp_secret = "JBSWY3DPEHPK3PXP" # Base32 TOTP secret example
        backup_codes = ["code1", "code2", "code3"]
        
        cur.execute("""
            SELECT register_user_mfa(%s, 'totp', %s, %s, %s);
        """, (user_id, totp_secret, backup_codes, vault_key))
        mfa_id = cur.fetchone()[0]
        conn.commit()
        print(f"MFA Registered. ID: {mfa_id}")
        
        cur.execute("""
            SELECT get_user_mfa_secret(%s, 'totp', %s);
        """, (user_id, vault_key))
        decrypted_secret = cur.fetchone()[0]
        conn.commit()
        print(f"Decrypted TOTP Secret: {decrypted_secret}")
        assert decrypted_secret == totp_secret, "Decrypted secret mismatch"
        
        # Test 6: Verify successful credentials verification now returns is_mfa_enabled = TRUE
        print("\n--- Test 6: Auth check with MFA enabled ---")
        cur.execute("""
            SELECT is_mfa_enabled FROM authenticate_user_credentials(
                'test_auth_user',
                'SuperSecurePassword123!'
            );
        """)
        mfa_enabled = cur.fetchone()[0]
        conn.commit()
        print(f"Auth check is_mfa_enabled: {mfa_enabled}")
        assert mfa_enabled is True, "Auth should report MFA enabled"
        
        # Clean up
        cur.execute("DELETE FROM users WHERE id = %s;", (user_id,))
        conn.commit()
        print("\nAll database authentication and security tests passed successfully! 🎉")
        
    except Exception as e:
        print(f"Test failed with error: {e}")
        conn.rollback()
        sys.exit(1)
    finally:
        cur.close()
        conn.close()

if __name__ == "__main__":
    run_tests()
