# Gorks

![](gorks.jpeg)


**Google Dorks finally made easy to run without hiding.**

## Quick Start

```bash
pip3 install -r requirements
# Use --siterestrict if you have configured less than 10 domains in the cseid
python3 gorks.py --cseid <cseid> --dorks ./ghdb.json [--api-key <api_key>|--api-keys-file </path/apikeys>] [--siterestrict] [--json-file </oath/to/json_file>] 2>/dev/null
```

Create a **Google Custom Search Engine** in https://programmablesearchengine.google.com/, configure the **domain(s)** where you want to search the Dorks in that engine, and **get the ID** and use it in the `--cseid` param.

**Please, note that 1 execution of Gorks over all the google hacking database in GCSE costs around 80$ !!**

Create a **API key for the Custom Search** service in https://console.cloud.google.com/apis/api/customsearch.googleapis.com/metrics

You can **download an updated `ghdb.json`** from https://github.com/carlospolop/Auto_Wordlists/blob/main/wordlists/ghdb.json

## Custom search endpoints

The default endpoint is `https://www.googleapis.com/customsearch/v1`.
To use a trusted adapter that accepts the same `key`, `cx`, `q`, `num`, and
`start` parameters and returns the CSE JSON schema, set `GOOGLE_CSE_BASE_URL`
or pass `--base-url` (which takes precedence):

```bash
python3 gorks.py --cseid <cseid> --api-key <api_key> --dorks ./ghdb.json \
  --base-url https://search.example.com/customsearch/v1
```

`--siterestrict` appends `/siterestrict` to the endpoint path unless already
present. Existing endpoint query parameters are preserved; current search
parameters override matching values. Queries and parameter values are URL-encoded.
Only use endpoints you trust: they receive your API key and search queries.
This option does not translate other search APIs into the CSE schema.

## Tests

```bash
pip3 install -r requirements.txt
python3 -m unittest discover -s tests -v
```

The tests mock search requests; they do not call Google or consume API quota.

If you like **Gorks** you will probably like also **[Pastos](https://github.com/carlospolop/Pastos)** and **[Leakos](https://github.com/carlospolop/Leakos)**
