# Cryptographic Vault Prototype: RSA Encryption with ZK-SNARK Verification

## Overview
This repository contains a C++ prototype for a secure data vault that integrates RSA encryption with Zero-Knowledge Succinct Non-Interactive Arguments of Knowledge (ZK-SNARKs). The core objective is to allow a user to prove ownership of a private key—and therefore the right to decrypt a payload—without ever revealing the private key to the server.

## Cryptographic Architecture
Instead of standard authentication, this system utilizes **libsnark** to construct a cryptographic circuit. 
* **Internal Hashing:** The circuit computes the SHA-256 hash of the private key internally.
* **Zero-Knowledge Proof:** It generates a proof that the user possesses the pre-image (the private key) corresponding to the public 256-bit commitment hash stored on the server.
* **RSA Integration:** Utilizes the **NTL (Number Theory Library)** for handling the underlying RSA encryption logic.

## Tech Stack & Libraries
* **Language:** C++
* **Zero-Knowledge Proofs:** `libsnark` (R1CS PPZK-SNARK)
* **Encryption/Math:** `NTL` (Number Theory Library), `GMP`
* **Gadgets:** SHA-256 compression gadgets

## Core File
* `zk_vault_core.cpp`: Contains the primary R1CS constraint system generation, witness computation, and the prover/verifier simulation logic.

## Build Requirements
To compile and run this simulation, ensure you have the following dependencies installed in your Linux/WSL environment:
* `g++` (Compiler)
* `libsnark`
* `libgmp-dev`
* `libntl-dev`

*(Note: This is a research prototype designed to evaluate the computational bottlenecks and circuit constraints of SNARK proving, not a production-ready secure enclave.)*

