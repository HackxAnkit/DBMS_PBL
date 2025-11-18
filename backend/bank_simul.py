import mysql.connector
from mysql.connector import Error
from flask import Flask, jsonify, request
from flask_cors import CORS
import json
from decimal import Decimal
from datetime import datetime

# --- NEW IMPORTS FOR SECURITY ---
from flask_bcrypt import Bcrypt
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required, JWTManager
# --------------------------------

# Helper class to encode Decimals and other non-standard JSON types
class CustomJSONEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return float(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super(CustomJSONEncoder, self).default(obj)

app = Flask(__name__)
app.json_encoder = CustomJSONEncoder
# --- THIS LINE IS MODIFIED ---
# We are explicitly allowing the "Authorization" header for all API routes.
CORS(app, resources={r"/api/*": {"origins": "*", "allow_headers": ["Authorization", "Content-Type"]}})
# -----------------------------

# --- SETUP SECURITY ---
# IMPORTANT: Change this "super-secret-key" in a real application!
app.config["JWT_SECRET_KEY"] = "super-secret-key" 
bcrypt = Bcrypt(app)
jwt = JWTManager(app)
# ----------------------

# --- Database Connection ---
def create_connection():
    """Creates a new database connection."""
    try:
        connection = mysql.connector.connect(
            host='localhost',
            database='bank_simulation',
            user='root',
            password='ankitsql' # <-- Set to your password
        )
        return connection
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None

# Helper to fetch all rows as dictionaries
def fetch_all_as_dict(cursor):
    """Fetches all rows from a cursor and returns a list of dictionaries."""
    columns = [col[0] for col in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]

# Helper to fetch one row as a dictionary
def fetch_one_as_dict(cursor):
    """Fetches one row from a cursor and returns a dictionary."""
    columns = [col[0] for col in cursor.description]
    row = cursor.fetchone()
    return dict(zip(columns, row)) if row else None

# =====================================
# === CUSTOMER AUTH & SECURE ENDPOINTS ===
# =====================================

@app.route('/api/login', methods=['POST'])
def api_login():
    """Logs in a customer."""
    data = request.json
    username = data.get('username')
    password = data.get('password')

    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor()
        # Get the customer's ID and hashed password
        cursor.execute("SELECT customer_id, password FROM customer WHERE username = %s", (username,))
        user = fetch_one_as_dict(cursor)

        # Check if user exists and password is correct
        if user and bcrypt.check_password_hash(user['password'], password):
            # Create a new token with the customer_id as the identity
            access_token = create_access_token(identity=user['customer_id'])
            return jsonify(access_token=access_token), 200
        else:
            return jsonify({"error": "Invalid username or password"}), 401
            
    except Error as e:
        print(f"Login error: {e}")
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

@app.route('/api/my-accounts', methods=['GET'])
@jwt_required()
def api_get_my_accounts():
    """Gets all accounts for the currently logged-in customer."""
    current_customer_id = get_jwt_identity() # Get user ID from token
    
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor()
        query = "SELECT * FROM accounts WHERE customer_id = %s AND status = 'ACTIVE'"
        cursor.execute(query, (current_customer_id,))
        accounts = fetch_all_as_dict(cursor)
        
        return jsonify(accounts), 200
            
    except Error as e:
        print(f"Get my-accounts error: {e}")
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

@app.route('/api/my-transactions', methods=['GET'])
@jwt_required()
def api_get_my_transactions():
    """Gets all transactions for the currently logged-in customer."""
    current_customer_id = get_jwt_identity()
    
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor()
        # Join transactions with accounts to find all transactions for this customer
        query = """
            SELECT t.* FROM transactions t
            JOIN accounts a ON t.account_id = a.account_id
            WHERE a.customer_id = %s
            ORDER BY t.transaction_date DESC
            LIMIT 50
        """
        cursor.execute(query, (current_customer_id,))
        transactions = fetch_all_as_dict(cursor)
        
        return jsonify(transactions), 200
            
    except Error as e:
        print(f"Get my-transactions error: {e}")
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

@app.route('/api/transfer', methods=['POST'])
@jwt_required()
def api_transfer_money():
    """Performs a money transfer from the logged-in user to another account."""
    current_customer_id = get_jwt_identity()
    data = request.json
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = Decimal(data.get('amount'))
    description = data.get('description', 'Bank Transfer')

    if amount <= 0:
        return jsonify({"error": "Transfer amount must be positive."}), 400

    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor(dictionary=True)
        
        # --- Start Database Transaction ---
        connection.start_transaction()

        # 1. Get and lock sender's account, check balance and ownership
        cursor.execute(
            "SELECT balance, customer_id FROM accounts WHERE account_id = %s FOR UPDATE", 
            (from_account_id,)
        )
        sender_account = cursor.fetchone()

        if not sender_account:
            connection.rollback()
            return jsonify({"error": "Sender account not found."}), 404
        
        if sender_account['customer_id'] != current_customer_id:
            connection.rollback()
            return jsonify({"error": "You do not own this account."}), 403 # Forbidden
            
        if sender_account['balance'] < amount:
            connection.rollback()
            return jsonify({"error": "Insufficient funds."}), 400

        # 2. Get and lock receiver's account
        cursor.execute(
            "SELECT account_id, name_on_account FROM accounts WHERE account_number = %s FOR UPDATE",
            (to_account_number,)
        )
        receiver_account = cursor.fetchone()

        if not receiver_account:
            connection.rollback()
            return jsonify({"error": "Recipient account not found."}), 404
        
        if receiver_account['account_id'] == int(from_account_id):
            connection.rollback()
            return jsonify({"error": "Cannot transfer to the same account."}), 400

        receiver_account_id = receiver_account['account_id']
        receiver_name = receiver_account['name_on_account']

        # 3. Debit sender
        new_sender_balance = sender_account['balance'] - amount
        cursor.execute(
            "UPDATE accounts SET balance = %s WHERE account_id = %s",
            (new_sender_balance, from_account_id)
        )

        # 4. Credit receiver
        cursor.execute(
            "UPDATE accounts SET balance = balance + %s WHERE account_id = %s",
            (amount, receiver_account_id)
        )

        current_timestamp = datetime.now()
        utr_withdrawal = f"WTR{int(current_timestamp.timestamp())}{from_account_id}"
        utr_deposit = f"DTR{int(current_timestamp.timestamp())}{receiver_account_id}"

        # 5. Create withdrawal transaction record for sender
        trans_query = """
            INSERT INTO transactions (utr_number, transaction_date, transaction_amount, debited_date, account_id,
            balance_amount, description, modified_by, receiver_name, transaction_type, mode_of_transaction)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(trans_query, (
            utr_withdrawal, current_timestamp, amount, current_timestamp, from_account_id,
            new_sender_balance, f"Transfer to {receiver_name} ({to_account_number})", 
            str(current_customer_id), receiver_name, 'WITHDRAWAL', 'DEBIT'
        ))

        # 6. Create deposit transaction record for receiver
        # Get receiver's new balance
        cursor.execute("SELECT balance FROM accounts WHERE account_id = %s", (receiver_account_id,))
        new_receiver_balance = cursor.fetchone()['balance']
        
        cursor.execute("SELECT name_on_account FROM accounts WHERE account_id = %s", (from_account_id,))
        sender_name = cursor.fetchone()['name_on_account']

        cursor.execute(trans_query, (
            utr_deposit, current_timestamp, amount, current_timestamp, receiver_account_id,
            new_receiver_balance, f"Transfer from {sender_name}", 
            str(current_customer_id), receiver_name, 'DEPOSIT', 'CREDIT'
        ))

        # --- Commit Database Transaction ---
        connection.commit()
        
        return jsonify({"message": f"Successfully transferred {amount} to {receiver_name}."}), 200

    except Error as e:
        if connection:
            connection.rollback() # Rollback on any error
        print(f"Transfer error: {e}")
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# =====================================
# === ADMIN PANEL - ORIGINAL ENDPOINTS ===
# =====================================

# --- CUSTOMER ENDPOINTS ---
@app.route('/api/customers', methods=['GET'])
def api_get_customers():
    """Gets all customers (for admin panel)."""
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor()
        cursor.execute("SELECT customer_id, username, email, phone_number, city, status FROM customer")
        customers = fetch_all_as_dict(cursor)
        return jsonify(customers)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

@app.route('/api/customer', methods=['POST'])
def api_add_customer():
    """Adds a new customer (for admin panel)."""
    data = request.json
    
    # --- HASH THE PASSWORD ---
    password = data.get('password')
    if not password:
        return jsonify({"error": "Password is required"}), 400
    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
    # -------------------------

    query = """INSERT INTO customer (username, password, aadhar_number, permanent_address, state, country,
             city, email, phone_number, dob, age, gender, father_name, mother_name, status)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        cursor = connection.cursor()
        cursor.execute(query, (
            data.get('username'), 
            hashed_password,  # Store the hashed password
            data.get('aadhar_number'), 
            data.get('permanent_address'), 
            data.get('state'), 
            data.get('country'), 
            data.get('city'), 
            data.get('email'), 
            data.get('phone_number'), 
            data.get('dob'), 
            data.get('age'), 
            data.get('gender'), 
            data.get('father_name'), 
            data.get('mother_name'), 
            'ACTIVE'
        ))
        connection.commit()
        return jsonify({"message": "Customer added successfully", "customer_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

# --- BRANCH ENDPOINTS (Unchanged) ---
@app.route('/api/branches', methods=['GET'])
def api_get_branches():
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute("SELECT branch_id, branch_name, branch_code, city, manager_name FROM branch")
        data = fetch_all_as_dict(cursor)
        return jsonify(data)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/branch', methods=['POST'])
def api_add_branch():
    data = request.json
    query = """INSERT INTO branch (branch_name, branch_code, bank_name, ifsc_code, address, city, state,
             country, phone_number, email, manager_name)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute(query, (
            data.get('branch_name'), data.get('branch_code'), data.get('bank_name'), 
            data.get('ifsc_code'), data.get('address'), data.get('city'), 
            data.get('state'), data.get('country'), data.get('phone_number'), 
            data.get('email'), data.get('manager_name')
        ))
        connection.commit()
        return jsonify({"message": "Branch added successfully", "branch_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

# --- ACCOUNT ENDPOINTS (Admin-level) ---
@app.route('/api/accounts', methods=['GET'])
def api_get_accounts():
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute("SELECT account_id, customer_id, account_number, name_on_account, account_type, balance, status FROM accounts")
        data = fetch_all_as_dict(cursor)
        return jsonify(data)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/account', methods=['POST'])
def api_add_account():
    data = request.json
    query = """INSERT INTO accounts (customer_id, branch_id, account_type, bank_name, branch_name, balance,
             status, account_number, ifsc_code, name_on_account, linked_phone, saving_amount)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute(query, (
            data.get('customer_id'), data.get('branch_id'), data.get('account_type'),
            data.get('bank_name'), data.get('branch_name'), data.get('balance'),
            'ACTIVE', data.get('account_number'), data.get('ifsc_code'),
            data.get('name_on_account'), data.get('linked_phone'), data.get('saving_amount')
        ))
        connection.commit()
        return jsonify({"message": "Account added successfully", "account_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

# --- TRANSACTION ENDPOINTS (Admin-level) ---
@app.route('/api/transactions', methods=['GET'])
def api_get_transactions():
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute("SELECT transaction_id, utr_number, account_id, transaction_amount, transaction_date, transaction_type, mode_of_transaction FROM transactions")
        data = fetch_all_as_dict(cursor)
        return jsonify(data)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/transaction', methods=['POST'])
def api_add_transaction():
    """Adds a new transaction (admin-level), timestamp is realtime."""
    data = request.json
    query = """INSERT INTO transactions (utr_number, transaction_date, transaction_amount, debited_date, account_id,
             balance_amount, description, modified_by, receiver_name, transaction_type, mode_of_transaction)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None:
            return jsonify({"error": "Database connection failed"}), 500
        
        current_timestamp = datetime.now()
        cursor = connection.cursor()
        cursor.execute(query, (
            data.get('utr_number'), 
            current_timestamp,
            data.get('transaction_amount'), 
            current_timestamp,
            data.get('account_id'), 
            data.get('balance_amount'), 
            data.get('description'), 
            'admin', # Set 'modified_by' to 'admin' for admin panel transactions
            data.get('receiver_name'), 
            data.get('transaction_type'), 
            data.get('mode_of_transaction')
        ))
        connection.commit()
        return jsonify({"message": "Transaction added successfully", "transaction_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

# --- LOAN ENDPOINTS (Unchanged) ---
@app.route('/api/loans', methods=['GET'])
def api_get_loans():
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute("SELECT loan_id, customer_id, branch_id, loan_type, loan_amount, interest_rate, emi_amount, status FROM loan")
        data = fetch_all_as_dict(cursor)
        return jsonify(data)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/loan', methods=['POST'])
def api_add_loan():
    data = request.json
    query = """INSERT INTO loan (branch_id, customer_id, loan_type, loan_amount, interest_rate, start_date,
             end_date, status, emi_amount) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute(query, (
            data.get('branch_id'), data.get('customer_id'), data.get('loan_type'),
            data.get('loan_amount'), data.get('interest_rate'), data.get('start_date'),
            data.get('end_date'), data.get('status'), data.get('emi_amount')
        ))
        connection.commit()
        return jsonify({"message": "Loan added successfully", "loan_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()
        
# --- DEPOSITOR AND BORROWER ENDPOINTS (from old script, for completeness) ---

@app.route('/api/borrower', methods=['POST'])
def api_add_borrower():
    data = request.json
    query = "INSERT INTO borrower (customer_id, loan_id, borrowed_on) VALUES (%s, %s, %s)"
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute(query, (data.get('customer_id'), data.get('loan_id'), data.get('borrowed_on')))
        connection.commit()
        return jsonify({"message": "Borrower added successfully", "borrower_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/borrowers', methods=['GET'])
def api_view_borrowers():
    query = "SELECT borrower_id, customer_id, loan_id, borrowed_on FROM borrower"
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor(dictionary=True)
        cursor.execute(query)
        rows = cursor.fetchall()
        return jsonify(rows)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/depositor', methods=['POST'])
def api_add_depositor():
    data = request.json
    query = "INSERT INTO depositor (customer_id, account_id, joined_on) VALUES (%s, %s, %s)"
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor()
        cursor.execute(query, (data.get('customer_id'), data.get('account_id'), data.get('joined_on')))
        connection.commit()
        return jsonify({"message": "Depositor added successfully", "depositor_id": cursor.lastrowid}), 201
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()

@app.route('/api/depositors', methods=['GET'])
def api_view_depositors():
    query = "SELECT depositor_id, customer_id, account_id, joined_on FROM depositor"
    connection = None
    cursor = None
    try:
        connection = create_connection()
        if connection is None: return jsonify({"error": "Database connection failed"}), 500
        cursor = connection.cursor(dictionary=True)
        cursor.execute(query)
        rows = cursor.fetchall()
        return jsonify(rows)
    except Error as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if cursor: cursor.close()
        if connection: connection.close()


# --- Main execution ---
if __name__ == '__main__':
    app.run(debug=True)