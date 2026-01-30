# passphrase-service-fastapi
The passphrase service that will return a passPhrase with a sessionId. This passPhrase can be used for encryption. The sessionId can be used to retrieve the passPhrase for decryption.

To Run
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
```

Sign Up Example
```bash
curl -X "POST" "http://localhost:8000/signup" \
     -H 'Content-Type: application/json' \
     -d $'{
  "username": "test@kevikev.com",
  "password": "test123Test"
}'
```
Sign In Example
```bash
curl -X "POST" "http://localhost:8000/token" \
     -H 'Content-Type: application/x-www-form-urlencoded' \
     --data-urlencode "username=test@kevikev.com" \
     --data-urlencode "password=test123Test"
 ```

Create Example 
```bash
## Create PassPhrase
curl "http://localhost:8000/passphrase/create" \
     -H 'Authorization: Bearer <accessToken>'
```

Retrieve Example 
```bash
## Retrieve PassPhrase
curl -X "POST" "http://localhost:8000/passphrase/retrieve" \
     -H 'Content-Type: application/json' \
     -H 'Authorization: Bearer <accessToken>' \
     -d $'{
  "sessionId": "<sessionId"
}'
```

### NOTE:
To Create a passphrase, you need to send in a OAuth Token. This will use the username associated with the 
token and store that in the database with the passphrase and sessionId. This username must match the username associated
with the OAuth Token used to retrieve the passphrase. When starting this application, you must sign up as the database
is in memory.