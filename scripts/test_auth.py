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
        cur.execute("DELETE FROM users WHERE email = 'new_email@qw3rty.ai';")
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
        
        # Mark email as verified to allow login tests to proceed
        cur.execute("UPDATE users SET is_email_verified = TRUE WHERE id = %s;", (user_id,))
        conn.commit()
        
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
        backup_codes = ["backup_code_abc123", "backup_code_xyz987", "backup_code_foo456"]
        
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

        # Test 7: MFA Backup Code Consumption
        print("\n--- Test 7: MFA Backup Code Consumption ---")
        # Try invalid backup code
        cur.execute("SELECT use_mfa_backup_code(%s, 'wrong_backup_code');", (user_id,))
        success = cur.fetchone()[0]
        conn.commit()
        print(f"Bypass with wrong backup code: {success}")
        assert success is False, "Wrong backup code bypassed MFA"

        # Try correct backup code
        cur.execute("SELECT use_mfa_backup_code(%s, 'backup_code_xyz987');", (user_id,))
        success = cur.fetchone()[0]
        conn.commit()
        print(f"Bypass with correct backup code: {success}")
        assert success is True, "Valid backup code failed to bypass MFA"

        # Try same correct backup code again (should fail)
        cur.execute("SELECT use_mfa_backup_code(%s, 'backup_code_xyz987');", (user_id,))
        success = cur.fetchone()[0]
        conn.commit()
        print(f"Bypass with already consumed backup code: {success}")
        assert success is False, "Consumed backup code bypassed MFA again"

        # Check remaining backup codes in database
        cur.execute("SELECT backup_codes FROM user_mfa WHERE user_id = %s AND mfa_type = 'totp';", (user_id,))
        remaining_codes = cur.fetchone()[0]
        print(f"Remaining backup codes: {remaining_codes}")
        assert "backup_code_xyz987" not in remaining_codes, "Consumed code still present"
        assert len(remaining_codes) == 2, "Wrong number of remaining codes"
        conn.commit()

        # Test 8: Email Change and Hijack Reversal Recovery
        print("\n--- Test 8: Email Change and Hijack Reversal Recovery ---")
        cur.execute("SELECT initiate_email_change(%s, 'new_email@qw3rty.ai', 7);", (user_id,))
        revert_token = cur.fetchone()[0]
        conn.commit()
        print(f"Initiated email change. Revert token: {revert_token}")

        # Check that user email is updated
        cur.execute("SELECT email FROM users WHERE id = %s;", (user_id,))
        current_email = cur.fetchone()[0]
        print(f"Current user email: {current_email}")
        assert current_email == "new_email@qw3rty.ai", "Email change failed to commit"

        # Revert the email change using token
        cur.execute("SELECT * FROM revert_email_change(%s);", (revert_token,))
        revert_res = cur.fetchone()
        conn.commit()
        print(f"Revert Result: {revert_res}")
        assert revert_res[0] is True, "Revert function failed"
        assert revert_res[1] == user_id, "User ID mismatch in revert"
        assert revert_res[2] == "test_auth@qw3rty.ai", "Revert failed to return old email"

        # Check that user email is restored and account is locked
        cur.execute("SELECT email, locked_until FROM users WHERE id = %s;", (user_id,))
        email, locked_until = cur.fetchone()
        print(f"Restored user email: {email}, Locked until: {locked_until}")
        assert email == "test_auth@qw3rty.ai", "Email was not restored"
        assert locked_until is not None, "User account should be locked for recovery"
        conn.commit()

        # Reset lock manually to continue
        cur.execute("UPDATE users SET locked_until = NULL WHERE id = %s;", (user_id,))
        conn.commit()

        # Test 9: Soft Delete & Recovery
        print("\n--- Test 9: Soft Delete & Recovery ---")
        # Add a dummy session
        session_token_hash = "test_session_hash"
        cur.execute("""
            INSERT INTO user_sessions (user_id, session_token_hash, expires_at)
            VALUES (%s, %s, now() + INTERVAL '1 hour');
        """, (user_id, session_token_hash))
        conn.commit()

        # Trigger soft delete
        cur.execute("SELECT soft_delete_user(%s);", (user_id,))
        success = cur.fetchone()[0]
        conn.commit()
        print(f"Soft delete user: {success}")
        assert success is True, "Soft delete user failed"

        # Verify authentication fails (since is_active = FALSE)
        cur.execute("SELECT status FROM authenticate_user_credentials('test_auth_user', 'SuperSecurePassword123!');")
        status = cur.fetchone()[0]
        print(f"Auth check after soft-delete: {status}")
        assert status == 'inactive', "Expected account to report inactive"
        conn.commit()

        # Verify active sessions are revoked
        cur.execute("SELECT is_revoked FROM user_sessions WHERE user_id = %s;", (user_id,))
        is_revoked = cur.fetchone()[0]
        print(f"Active user session status after soft-delete: is_revoked = {is_revoked}")
        assert is_revoked is True, "User session not revoked upon soft-delete"
        conn.commit()

        # Restore account
        cur.execute("SELECT restore_user(%s);", (user_id,))
        success = cur.fetchone()[0]
        conn.commit()
        print(f"Restore user: {success}")
        assert success is True, "Restore user failed"

        # Verify auth succeeds again
        cur.execute("SELECT status FROM authenticate_user_credentials('test_auth_user', 'SuperSecurePassword123!');")
        status = cur.fetchone()[0]
        print(f"Auth check after restore: {status}")
        assert status == 'success', "Auth check failed after restore"
        conn.commit()

        # Test 10: Account Recovery Tokens
        print("\n--- Test 10: Account Recovery Tokens ---")
        cur.execute("SELECT create_recovery_token(%s, 'password_reset', 30);", (user_id,))
        rec_token = cur.fetchone()[0]
        conn.commit()
        print(f"Created recovery token: {rec_token}")

        # Verify and consume
        cur.execute("SELECT * FROM verify_recovery_token(%s, 'password_reset');", (rec_token,))
        verify_res = cur.fetchone()
        conn.commit()
        print(f"Verify recovery token result: {verify_res}")
        assert verify_res[0] is True, "Verify recovery token failed"
        assert verify_res[1] == user_id, "User ID mismatch in recovery verification"

        # Consume again (should fail)
        cur.execute("SELECT * FROM verify_recovery_token(%s, 'password_reset');", (rec_token,))
        verify_res = cur.fetchone()
        conn.commit()
        print(f"Re-consume recovery token result: {verify_res}")
        assert verify_res[0] is False, "Verify recovery token succeeded on reused token"

        # Test 11: Email Verification Flow
        print("\n--- Test 11: Email Verification Flow ---")
        # 1. Register a temporary user
        cur.execute("DELETE FROM users WHERE email = 'test_verify@qw3rty.ai';")
        conn.commit()
        cur.execute("""
            SELECT register_user(
                'test_verify@qw3rty.ai',
                'test_verify_user',
                'Password456!',
                'Test Verify User'
            );
        """)
        verify_user_id = cur.fetchone()[0]
        conn.commit()
        print(f"Registered unverified user. ID: {verify_user_id}")

        # 2. Authenticate: should fail with email_unverified
        cur.execute("SELECT status FROM authenticate_user_credentials('test_verify_user', 'Password456!');")
        status = cur.fetchone()[0]
        print(f"Initial authentication status: {status}")
        assert status == 'email_unverified', "Expected status to be email_unverified"
        conn.commit()

        # 3. Create verification code
        cur.execute("SELECT create_verification_code(%s, 'email_verification', 10);", (verify_user_id,))
        raw_code = cur.fetchone()[0]
        conn.commit()
        print(f"Generated email verification code: {raw_code}")

        # 4. Verify code
        cur.execute("SELECT verify_verification_code(%s, 'email_verification', %s);", (verify_user_id, raw_code))
        is_valid = cur.fetchone()[0]
        conn.commit()
        print(f"Verify code result: {is_valid}")
        assert is_valid is True, "Verification code should be valid"

        # 5. Mark as verified
        cur.execute("UPDATE users SET is_email_verified = TRUE WHERE id = %s;", (verify_user_id,))
        conn.commit()
        print("Updated user to is_email_verified = TRUE")

        # 6. Authenticate again: should succeed
        cur.execute("SELECT status FROM authenticate_user_credentials('test_verify_user', 'Password456!');")
        status = cur.fetchone()[0]
        print(f"Post-verification authentication status: {status}")
        assert status == 'success', "Expected status to be success"
        conn.commit()

        # 7. Clean up verify user
        cur.execute("DELETE FROM users WHERE id = %s;", (verify_user_id,))
        conn.commit()

        # Clean up
        cur.execute("DELETE FROM users WHERE id = %s;", (user_id,))
        conn.commit()
        print("\nAll database authentication, recovery, soft-delete, and backup code tests passed successfully! 🎉")
        
    except Exception as e:
        print(f"Test failed with error: {e}")
        conn.rollback()
        sys.exit(1)
    finally:
        cur.close()
        conn.close()

if __name__ == "__main__":
    run_tests()
