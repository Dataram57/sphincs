#!/usr/bin/env bash

set -Eeuo pipefail

curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/refs/heads/master/gen-val/json-files/SLH-DSA-keyGen-FIPS205/prompt.json \
  -o keygen_prompt.json
curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/refs/heads/master/gen-val/json-files/SLH-DSA-keyGen-FIPS205/expectedResults.json \
  -o keygen_result.json



curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigGen-FIPS205/prompt.json \
  -o sign_prompt.json
curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigGen-FIPS205/expectedResults.json \
  -o sign_result.json



curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/refs/heads/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/prompt.json \
  -o verify_prompt.json
curl -L \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/refs/heads/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/expectedResults.json \
  -o verify_result.json



#print checksums
sha256sum keygen_prompt.json keygen_result.json sign_prompt.json sign_result.json verify_prompt.json verify_result.json


