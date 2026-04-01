// zk_rsa_ntl_sha256.cpp
// Educational demo: RSA encryption with ZK-SNARK proof of knowledge of private key (d)
// using libsnark's SHA-256 gadget (no MiMC dependency).

#define CURVE_ALT_BN128

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <algorithm>
#include <NTL/ZZ.h>

#include <libff/common/default_types/ec_pp.hpp>
#include <libsnark/relations/constraint_satisfaction_problems/r1cs/r1cs.hpp>
#include <libsnark/gadgetlib1/protoboard.hpp>
#include <libsnark/gadgetlib1/gadgets/hashes/sha256/sha256_gadget.hpp>
#include <libsnark/zk_proof_systems/ppzksnark/r1cs_ppzksnark/r1cs_ppzksnark.hpp>
#include <libsnark/gadgetlib1/gadgets/hashes/sha256/sha256_components.hpp>
#include <libsnark/gadgetlib1/gadgets/hashes/sha256/sha256_aux.hpp>


std::vector<bool> pad_to_512(const std::vector<bool>& in) {
    std::vector<bool> out = in;
    if (out.size() > 512) out.resize(512);
    if (out.size() < 512) out.resize(512, false); // zero-pad
    return out;
}


using namespace std;
using namespace NTL;
using namespace libsnark;
using namespace libff;

using ppT = default_ec_pp;

// ---------- Utility: Convert NTL::ZZ to binary vector (256 bits) ----------
vector<bool> zz_to_bits(const ZZ &z, size_t bits = 256) {
    vector<bool> out(bits, false);
    ZZ tmp = z;
    for (size_t i = 0; i < bits && tmp > 0; ++i) {
        out[bits - 1 - i] = IsOdd(tmp);
        tmp >>= 1;
    }
    return out;
}

// ---------- RSA helpers ----------
ZZ rsa_encrypt_block(const ZZ &m, const ZZ &e, const ZZ &n) {
    return PowerMod(m, e, n);
}
ZZ rsa_decrypt_block(const ZZ &c, const ZZ &d, const ZZ &n) {
    return PowerMod(c, d, n);
}

// ---------- I/O helpers ----------
void writeZZ(const string &filename, const ZZ &z) {
    ofstream f(filename);
    f << z;
}
ZZ readZZ(const string &filename) {
    ifstream f(filename);
    ZZ z;
    f >> z;   // NTL supports stream input for ZZ
    return z;
}
ZZ str_to_ZZ_block(const string &s) {
    ZZ x(0);
    for (unsigned char ch : s) x = x * 256 + ZZ(ch);
    return x;
}
string ZZ_block_to_str(const ZZ &z) {
    ZZ tmp = z;
    if (tmp == 0) return {};
    vector<unsigned char> bytes;
    while (tmp > 0) {
        bytes.push_back((unsigned char)to_int(tmp % 256));
        tmp /= 256;
    }
    reverse(bytes.begin(), bytes.end());
    return string(bytes.begin(), bytes.end());
}

// ---------- Main ----------
int main() {
    cout << "ZK-RSA (SHA-256 version)\n";
    
    //ppT::init_public_params();
    cout << "1) keygen+commit\n2) encrypt\n3) prove & decrypt\n4) EXIT\n> ";
    int choice; cin >> choice; cin.ignore();
	if (choice == 1) {
	    ppT::init_public_params();
	    long bits;
	    cout << "Enter bit-size for primes (e.g., 64): ";
	    cin >> bits; cin.ignore();

	    // RSA keygen
	    ZZ p = GenPrime_ZZ(bits);
	    ZZ q = GenPrime_ZZ(bits);
	    ZZ n = p * q;
	    ZZ phi = (p - 1) * (q - 1);
	    ZZ e = conv<ZZ>(65537);
	    ZZ d = InvMod(e, phi);

	    writeZZ("n.txt", n);
	    writeZZ("e.txt", e);
	    writeZZ("d.txt", d);
	    cout << "Keys saved.\n";

	// --- ZK COMMIT TO d USING SHA-256 ---

	protoboard<Fr<ppT>> pb;

	// Public digest first (these become primary inputs)
	digest_variable<Fr<ppT>> hash_out(pb, 256, "hash_out");

	// A proper 512-bit SHA-256 message block
	block_variable<Fr<ppT>> input_block(pb, 512, "input_block");

	// Wire SHA-256 compression: IV + 512-bit block → 256-bit digest
	auto IV = SHA256_default_IV(pb);
	sha256_compression_function_gadget<Fr<ppT>> sha_g(pb, IV, input_block.bits, hash_out, "sha_g");

	// 1) Constraints FIRST
	sha_g.generate_r1cs_constraints();

	// 2) Prepare 512 input bits: 256 LSBs of d, then zero-pad to 512
	auto bits256 = zz_to_bits(d, 256);
	auto bits512  = pad_to_512(bits256);

	// 3) Feed the block's witness safely (no pb.val calls)
	input_block.generate_r1cs_witness(bits512);

	// 4) Compute the gadget witness (fills hash_out)
	sha_g.generate_r1cs_witness();

	// 5) Declare public inputs: 256 digest bits (allocated first)
	pb.set_input_sizes(256);

	// 6) Serialize commitment
	{
	    std::ofstream fc("commit.txt");
	    for (auto bit : hash_out.get_digest()) fc << (bit ? '1' : '0');
	}
	std::cout << "Commitment saved to commit.txt\n\n\n";
	
	}


    else if (choice == 2) {
        ppT::init_public_params();
        ZZ n = readZZ("n.txt");
        ZZ e = readZZ("e.txt");
        cout << "Enter message: ";
        string msg; getline(cin, msg);
        ZZ m = str_to_ZZ_block(msg);
        if (m >= n) { cout << "Message too large.\n\n\n"; return 0; }
        ZZ c = rsa_encrypt_block(m, e, n);
        writeZZ("cipher.txt", c);
        cout << "Ciphertext saved.\n\n\n";
        
    }

    else if (choice == 3) {
	    // initialize libff/libsnark for this run (do this before creating protoboard/gadgets)
	    ppT::init_public_params();

	    // load RSA & files
	    ZZ n = readZZ("n.txt");
	    ZZ d = readZZ("d.txt");
	    ZZ c = readZZ("cipher.txt");

	    // read and sanitize commit string
	    string commit_str;
	    {
		ifstream f("commit.txt");
		if (!f.is_open()) { cout << "commit.txt missing\n\n"; return 0;}
		f >> commit_str; // stream >> trims whitespace; ensures no newline chars
	    }
	    if (commit_str.size() != 256) {
		cout << "commit.txt length != 256 bits (" << commit_str.size() << ") — aborting\n\n";
		return 0;
	    }

	    // ---------- build protoboard and circuit ----------
	    protoboard<Fr<ppT>> pb;

	    // 1) Allocate public commitment bits FIRST so they are primary inputs
	    pb_variable_array<Fr<ppT>> pub_commit_bits;
	    pub_commit_bits.allocate(pb, 256, "pub_commit_bits");

	    // Immediately tell the protoboard how many are primary inputs
	    pb.set_input_sizes(256);

	    // 2) Allocate computed digest variable (gadget output, private until we expose)
	    digest_variable<Fr<ppT>> hash_out(pb, 256, "hash_out");

	    // 3) Private 512-bit input block (witness)
	    block_variable<Fr<ppT>> input_block(pb, 512, "input_block");

	    // 4) Wire SHA-256 gadget (IV + block -> digest)
	    auto IV = SHA256_default_IV(pb);
	    sha256_compression_function_gadget<Fr<ppT>> sha_g(pb, IV, input_block.bits, hash_out, "sha_g");

	    // 5) Generate constraints for the SHA gadget (do this before adding equality constraints)
	    sha_g.generate_r1cs_constraints();

	    // 6) Add equality constraints pub_commit_bits[i] == hash_out.bits[i]
	    //    (form: pub_commit_bits * 1 = hash_out.bits[i])
	    for (size_t i = 0; i < 256; ++i) {
		linear_combination<Fr<ppT>> A; A.add_term(pub_commit_bits[i], Fr<ppT>::one());
		linear_combination<Fr<ppT>> B(Fr<ppT>::one()); // constant 1
		linear_combination<Fr<ppT>> C; C.add_term(hash_out.bits[i], Fr<ppT>::one());
		pb.add_r1cs_constraint(r1cs_constraint<Fr<ppT>>(A, B, C),
		                       "commit_eq_" + std::to_string(i));
	    }

	    // ---------- assign witness values ----------
	    // 7) Set public input values from commit.txt (these become pb.primary_input())
	    for (size_t i = 0; i < 256; ++i) {
		bool bit = (commit_str[i] == '1');
		pb.val(pub_commit_bits[i]) = bit ? Fr<ppT>::one() : Fr<ppT>::zero();
	    }

	    // 8) Prepare the private witness: d -> 256 bits -> pad to 512 -> set block witness
	    auto bits256 = zz_to_bits(d, 256);
	    auto bits512 = pad_to_512(bits256); // zeros pad to 512
	    input_block.generate_r1cs_witness(bits512);

	    // 9) Compute SHA gadget witness (fill hash_out.bits based on input_block)
	    sha_g.generate_r1cs_witness();

	    // ---------- check satisfiability BEFORE proving ----------
	    if (!pb.is_satisfied()) {
		cout << "Constraints NOT satisfied for given witness. Proof impossible. Aborting.\n\n";
		return 0;
	    }

	    // 10) Generate keypair, proof and verify
	    auto cs = pb.get_constraint_system();
	    auto keypair = r1cs_ppzksnark_generator<ppT>(cs);
	    auto proof   = r1cs_ppzksnark_prover<ppT>(keypair.pk, pb.primary_input(), pb.auxiliary_input());
	    bool ok      = r1cs_ppzksnark_verifier_strong_IC<ppT>(keypair.vk, pb.primary_input(), proof);
	    cout << "Proof verified? " << (ok ? "YES" : "NO") << "\n\n";
	    if (!ok) return 0;

	    // 11) Decrypt after successful proof (client-side decryption in real system)
	    ZZ m = rsa_decrypt_block(c, d, n);
	    cout << "Decrypted message: " << ZZ_block_to_str(m) << "\n\n";
	}

	    else if (choice == 4) return 0;

	    else {cout << "Unknown choice\n\n\n"; return 0;}

    return 0;
}

