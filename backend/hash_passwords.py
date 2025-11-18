import mysql.connector
from mysql.connector import Error
from flask_bcrypt import Bcrypt
import sys

# --- Database Connection ---
def create_connection():
    """Creates a new database connection."""
    try:
        connection = mysql.connector.connect(
            host='localhost',
            database='bank_simulation',
            user='root',
            password='ankitsql' # <-- Your password
        )
        return connection
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None

def hash_passwords():
    """
    Finds all plain-text passwords in the customer table
    and updates them to secure bcrypt hashes.
    """
    connection = None
    cursor = None
    bcrypt = Bcrypt()
    
    try:
        connection = create_connection()
        if connection is None:
            print("Could not connect to database.")
            return

        cursor = connection.cursor(dictionary=True)
        
        # Get all users
        cursor.execute("SELECT customer_id, password FROM customer")
        users = cursor.fetchall()
        
        updated_count = 0
        
        for user in users:
            plain_password = user['password']
            
            # Check if password is NOT already a hash
            # A valid bcrypt hash will start with $2a$, $2b$, etc.
            if not plain_password.startswith(b'$2b'.decode('utf-8')):
                print(f"Updating password for customer_id: {user['customer_id']}...")
                
                # Hash the plain-text password
                hashed_password = bcrypt.generate_password_hash(plain_password).decode('utf-8')
                
                # Update the database
                cursor.execute(
                    "UPDATE customer SET password = %s WHERE customer_id = %s", 
                    (hashed_password, user['customer_id'])
                )
                updated_count += 1
            else:
                print(f"Password for customer_id: {user['customer_id']} is already hashed.")

        if updated_count > 0:
            connection.commit()
            print(f"\nSuccess! Updated {updated_count} passwords to secure hashes.")
        else:
            print("\nAll passwords were already secure. No changes needed.")
            
    except Error as e:
        print(f"An error occurred: {e}")
        if connection:
            connection.rollback()
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

# --- Main execution ---
if __name__ == '__main__':
    # This check ensures you are running this script with your virtual environment
    if sys.prefix == sys.base_prefix:
        print("\n--- ERROR ---")
        print("You are not in a virtual environment (venv).")
        print("Please activate your venv first by running:")
        print("source venv/bin/activate")
        print("----------------\n")
    else:
        print("Starting password hashing script...")
        hash_passwords()