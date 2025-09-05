#!/usr/bin/env python3

import requests

def debug_step_by_step():
    print("=== Step-by-step SQL Injection Detection Debug ===")
    response = requests.get("http://localhost:5000/users/v1/1", timeout=10)
    
    response_text = response.text.lower()
    
    # Test individual SQL error indicators
    sql_errors = [
        'mysql_fetch_array',
        'ora-01756', 
        'microsoft ole db provider',
        'unclosed quotation mark',
        'quoted string not properly terminated',
        'sql syntax',
        'mysql error',
        'postgresql error',
        'sqlite error',
        'syntax error',
        'unexpected token',
        'invalid query',
        'sqlite3.operationalerror',
        'mysql_num_rows',
        'ora-00933',
        'ora-00942',
        'pg_query',
        'warning: mysql',
        'valid mysql result',
        'mysqlclient',
        'postgresql query failed',
        'sqlite_exec',
        'sqlite_query',
        'sqlite_open',
        'near "',
        'sql command not properly ended',
        'ora-01756',
        'ora-00904',
        'ora-02020',
        'no such table',  # SQLite specific
        'sqlalchemy.exc.operationalerror',  # VAmPI specific
        'sql:',  # General SQL reference
        'traceback',  # Python traceback in response
        'sqlite3',  # SQLite references
        'database error',
        'db error'
    ]
    
    print(f"Response status: {response.status_code}")
    print(f"Response text length: {len(response_text)}")
    
    # Check each error individually
    found_errors = []
    for error in sql_errors:
        if error in response_text:
            found_errors.append(error)
            print(f"FOUND: '{error}'")
    
    print(f"\nTotal errors found: {len(found_errors)}")
    print(f"Found errors: {found_errors}")
    
    # Check the VAmPI-specific condition
    if response.status_code == 500:
        print(f"Status code is 500: True")
        database_terms = ['database', 'sql', 'query', 'table', 'sqlite', 'operationalerror']
        found_db_terms = [term for term in database_terms if term in response_text]
        print(f"Database terms found: {found_db_terms}")
        print(f"Should trigger VAmPI condition: {len(found_db_terms) > 0}")
    
    # Check error-based injection condition
    if response.status_code in [400, 500]:
        error_terms = ['error', 'exception', 'warning', 'failed', 'traceback']
        found_error_terms = [term for term in error_terms if term in response_text]
        print(f"Error terms found: {found_error_terms}")
        print(f"Should trigger error-based condition: {len(found_error_terms) > 0}")
    
    # Final decision
    print("\n=== Final Decision Logic ===")
    
    # First check: SQL error indicators
    for error in sql_errors:
        if error in response_text:
            print(f"Decision: VULNERABLE - Found SQL error: '{error}'")
            return True
    
    # Second check: VAmPI-specific
    if response.status_code == 500:
        if any(term in response_text for term in ['database', 'sql', 'query', 'table', 'sqlite', 'operationalerror']):
            print(f"Decision: VULNERABLE - VAmPI SQL error condition met")
            return True
    
    # Third check: Error-based
    if response.status_code in [400, 500] and any(
        error_term in response_text for error_term in ['error', 'exception', 'warning', 'failed', 'traceback']
    ):
        print(f"Decision: VULNERABLE - Error-based condition met")
        return True
    
    print("Decision: NOT VULNERABLE")
    return False

if __name__ == "__main__":
    debug_step_by_step()
