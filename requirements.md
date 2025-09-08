# Secure cache storage

## Introduction
as we want to store cache data in production env, we might need to cherry pick what can be stored there safely, due to the nature of credentiality of the data. Some might just store credential data without any guard/encryption. Some store it with basic encryption, where the key to encrypt are on the same server, but to make things more secure, it is suggested to encrypt the content with off-site key location.

## Simulation

### bare-cache
* located on `/bare-cache'
* run on port 8001
* expose endpoint `PUT /cache` where it will set cache with parameter
** key, string
** value, string
result is empty response, with 200 ok http status code
* expose endpoint `GET /cache`, where it will get cache based on query parameter, `key`, with result is raw text of cache content
* put the cache on redis db 1, to differentiate between multiple simulation

### basic-cache
* located on '/basic-cache'
* run on port 8002
* expose same endpoint like bare-cache, with different logic behind the hood. it load `key` from env variable, and encrypt on saving to cache with basic symmetrics encryption (your choice), and decrypt on reading it
* put the cache on redis db 2

### vault-cache
* located on '/vault-cache'
* run on port 8003
* expose same endpoint like basic cache, but different logic for encryption or decryption. it uses hashicorp vault DEK encrypt/decrypt. the hashicorp vault is on docker compose
* put the cache on redis db 3

### vault-cache-local
* located on 'vault-cache-local'
* run on port 8004
* similar to vault-cache system, but uses envelope encryption (data key generation). on encryption flow, client will get two keys from vault: one plaintext data key, one encrypted data key. plaintext key will be used to encrypt data locally with AES-GCM, then client will store cipher text and encrypted key (from vault). on decrypt flow, client will decrypt the encrypted key by asking vault, and once the decrypted key is returned, client can decrypt the cipher text locally. this approach provides better security as plaintext keys never persist in storage. some call it envelope encryption. 
* put the cache on redis db 4


### tooling
* located on `/toolings'
* dump all content in redis via command '/toolings/cmd/main.go dump-all'
* dump all cache from bare-cache service via command '/toolings/cmd/main.go dump-bare', will dump all cache from db 1 
* dump all cache from basic-cache service via command '/toolings/cmd/main.go dump-basic', will dump all cache from db 2, it has optional parameter: `--key` where if provided, will decrypt all cache values with that key
* dump all cache from vault-cache service via command '/toolings/cmd/main.go dump-vault' will dump all cache from db 3
* dump all cache from vault-cache-local service via command '/toolings/cmd/main.go dump-vault-local' will dump all cache from db 4 


## Tech stacks
* go 1.24
* use slog for logging
* use valkey as redis replacement in docker compose
* use Gin as http router