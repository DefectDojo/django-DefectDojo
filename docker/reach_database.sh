#!/bin/bash

wait_for_database_to_be_reachable() {
    echo -n "Waiting for database to be reachable "
    failure_count=0
    DD_DATABASE_READINESS_TIMEOUT=${DD_DATABASE_READINESS_TIMEOUT:-30}
    # Connect through Django instead of "manage.py dbshell": dbshell runs the psql
    # client, which images that ship only the PostgreSQL runtime library do not have.
    # The first failure prints the error's last line; later retries only print a dot.
    until last_error=$(python3 manage.py shell --no-imports -c "from django.db import connection; connection.cursor().execute('SELECT 1')" 2>&1 > /dev/null)
    do
        failure_count=$((failure_count + 1))
        if [ "$failure_count" = 1 ]; then
            echo
            echo "Database not reachable yet: $(echo "$last_error" | tail -n 1)"
        fi
        echo -n "."
        sleep 1
        if [ "$DD_DATABASE_READINESS_TIMEOUT" = "$failure_count" ]; then
            echo
            echo "Database not reachable after $failure_count attempts. Last error:"
            echo "$last_error" | tail -n 2
            exit 1
        fi
    done
    cat <<EOD | python manage.py shell --no-imports
from django.db import connections
connections['default'].cursor()
EOD
    DB_TEST=$?
    if [[ $DB_TEST -ne 0 ]]; then
        echo "Simple database test failed with $DB_TEST"
    else
        echo "Simple database test was successful"
    fi
    return $DB_TEST 
}