const { HDNodeWallet, ripemd160, sha256, getBytes } = require('ethers');
const { Keypair } = require('@solana/web3.js');
const { derivePath } = require('ed25519-hd-key');
const bip39 = require('bip39');
const TronWeb = require('tronweb');

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Encode(buffer) {
    let x = BigInt('0x' + buffer.toString('hex'));
    let result = '';
    while (x > 0n) {
        result = BASE58_ALPHABET[Number(x % 58n)] + result;
        x = x / 58n;
    }
    for (let i = 0; i < buffer.length && buffer[i] === 0; i++) {
        result = '1' + result;
    }
    return result;
}

function base58CheckEncode(prefix, payloadBuffer) {
    const combined = Buffer.concat([Buffer.from([prefix]), payloadBuffer]);
    const hash1 = sha256(combined);
    const hash2 = sha256(hash1);
    const checksum = Buffer.from(hash2.substring(2, 10), 'hex');
    return base58Encode(Buffer.concat([combined, checksum]));
}

module.exports = async function handler(req, res) {
    console.log("Wallet derivation handler started.");

    // Only allow POST requests for security
    if (req.method !== 'POST') {
        return res.status(405).json({ success: false, error: 'Method Not Allowed' });
    }

    const { mnemonic, chain, index, action } = req.body;

    try {
        console.log(`Deriving for chain: ${chain}, index: ${index}`);
        const chainLower = (chain || '').toLowerCase();
        const idx = parseInt(index || '0', 10);
        const act = (action || 'address').toLowerCase();

        if (!mnemonic) {
            throw new Error("Missing required argument: mnemonic");
        }
        if (!bip39.validateMnemonic(mnemonic)) {
            throw new Error("Invalid mnemonic phrase provided");
        }

        let address = '';
        let privateKey = '';

        if (chainLower === 'evm') {
            const wallet = HDNodeWallet.fromPhrase(mnemonic, null, `m/44'/60'/0'/0/${idx}`);
            address = wallet.address;
            privateKey = wallet.privateKey;
        } else if (chainLower === 'solana') {
            const seed = bip39.mnemonicToSeedSync(mnemonic);
            const derivedSeed = derivePath(`m/44'/501'/0'/0'/${idx}'`, seed.toString('hex')).key;
            const keypair = Keypair.fromSeed(derivedSeed);
            address = keypair.publicKey.toBase58();
            privateKey = Buffer.from(keypair.secretKey).toString('hex');
        } else if (chainLower === 'tron') {
            const wallet = HDNodeWallet.fromPhrase(mnemonic, null, `m/44'/60'/0'/0/${idx}`);
            const tronWeb = new TronWeb({ fullHost: 'https://api.trongrid.io' });
            address = tronWeb.address.fromPrivateKey(wallet.privateKey.substring(2));
            privateKey = wallet.privateKey;
        } else if (chainLower === 'bitcoin') {
            const wallet = HDNodeWallet.fromPhrase(mnemonic, null, `m/44'/0'/0'/0/${idx}`);
            const pubKeyBytes = getBytes(wallet.publicKey);
            const sha256Hash = getBytes(sha256(pubKeyBytes));
            const ripemd160Hash = getBytes(ripemd160(sha256Hash));
            address = base58CheckEncode(0x00, Buffer.from(ripemd160Hash));
            privateKey = wallet.privateKey;
        } else {
            throw new Error(`Unsupported chain type: ${chainLower}`);
        }

        if (act === 'address') {
            res.status(200).json({ success: true, address });
        } else {
            res.status(200).json({ success: true, address, privateKey });
        }
    } catch (err) {
        console.error(`Error during wallet derivation for chain ${chain}:`, err);
        res.status(500).json({ success: false, error: err.message });
    }
};
