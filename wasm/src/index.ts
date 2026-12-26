/**
 * Bitcoin PQC WebAssembly Library
 * 
 * This module provides a TypeScript/JavaScript wrapper for the Bitcoin PQC
 * WebAssembly library, supporting both browser and Node.js environments.
 */

// Type definitions
export enum Algorithm {
    /** BIP-340 Schnorr + X-Only - Elliptic Curve Digital Signature Algorithm */
    SECP256K1_SCHNORR = 0,
    /** ML-DSA-44 (CRYSTALS-Dilithium) - Lattice-based signature scheme */
    ML_DSA_44 = 1,
    /** SLH-DSA-SHA2-128s (SPHINCS+) - Hash-based signature scheme */
    SLH_DSA_SHA2_128S = 2,
}

const MIN_PQC_KEYGEN_ENTROPY = 128;
const MIN_SECP_KEYGEN_ENTROPY = 32;
const MIN_SECP_MESSAGE_LENGTH = 32;

function minKeygenEntropySize(algorithm: Algorithm): number {
    return algorithm === Algorithm.SECP256K1_SCHNORR ? MIN_SECP_KEYGEN_ENTROPY : MIN_PQC_KEYGEN_ENTROPY;
}

function algorithmName(algorithm: Algorithm): string {
    return Algorithm[algorithm] ?? String(algorithm);
}

export interface KeyPair {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
    publicKeySize: number;
    secretKeySize: number;
}

export interface Signature {
    bytes: Uint8Array;
    size: number;
}

export interface ModuleConfig {
    getRandomValues?: (arr: Uint8Array) => Uint8Array;
    onRuntimeInitialized?: () => void;
    print?: (text: string) => void;
    printErr?: (text: string) => void;
}

export interface BitcoinPQCModule {
    ccall: (func: string, returnType: string, argTypes: string[], args: any[]) => any;
    cwrap: (func: string, returnType: string, argTypes: string[]) => Function;
    _malloc: (size: number) => number;
    _free: (ptr: number) => void;
    HEAP8: Uint8Array;
    HEAP32: Int32Array;
    HEAPU8: Uint8Array;
}

/**
 * BitcoinPQC class - Main interface for the WASM library
 */
export class BitcoinPQC {
    private module: BitcoinPQCModule | null = null;
    private initialized: boolean = false;

    /**
     * Initialize the WASM module
     * @param config Optional configuration for the module
     * @returns Promise that resolves when the module is ready
     */
    async init(config?: ModuleConfig): Promise<void> {
        if (this.initialized && this.module) {
            return;
        }

        // Dynamic import for browser/node compatibility
        let moduleFactory: any;

        // Check if we're in a browser environment
        // Use type guards to avoid TypeScript errors
        const hasWindow = typeof (globalThis as any).window !== 'undefined' ||
            (typeof (globalThis as any) !== 'undefined' && 'document' in (globalThis as any));
        const isBrowser = hasWindow;

        if (isBrowser) {
            // Browser: Check if Module is available globally (from script tag)
            const globalModule = (typeof globalThis !== 'undefined' ? (globalThis as any).Module : undefined) ||
                (typeof (globalThis as any).window !== 'undefined' ? ((globalThis as any).window as any).Module : undefined);

            if (globalModule) {
                moduleFactory = globalModule;
            } else {
                // Try to load via dynamic import (bitcoinpqc.js should be in same directory as dist/index.js)
                // Use type assertion to avoid TypeScript error about missing module
                try {
                    const module = await import('./bitcoinpqc.js' as any);
                    moduleFactory = module.default || module;
                } catch (error) {
                    throw new Error('bitcoinpqc.js not found. Make sure it is built and accessible. Error: ' + (error as Error).message);
                }
            }
        } else {
            // Node.js - use dynamic import for ES module compatibility
            const { createRequire } = await import('module');
            const require = createRequire(import.meta.url);
            // Use require for path and fs since they're CommonJS modules
            const path = require('path');
            const fs = require('fs');

            // Get the directory of the current module
            // import.meta.url is a file:// URL, need to convert to path
            const currentFileUrl = import.meta.url;
            const __dirname = path.dirname(
                currentFileUrl.startsWith('file://')
                    ? new URL(currentFileUrl).pathname
                    : currentFileUrl
            );
            // In dist/, bitcoinpqc.js should be in the same directory
            const wasmPath = path.join(__dirname, './bitcoinpqc.js');

            if (!fs.existsSync(wasmPath)) {
                throw new Error(`bitcoinpqc.js not found at ${wasmPath}. Make sure to build the WASM module first.`);
            }
            moduleFactory = require(wasmPath);
        }

        // Create module configuration
        const moduleConfig: any = {
            onRuntimeInitialized: () => {
                if (config?.onRuntimeInitialized) {
                    config.onRuntimeInitialized();
                }
            },
            print: config?.print || ((text: string) => console.log('WASM:', text)),
            printErr: config?.printErr || ((text: string) => console.error('WASM Error:', text)),
            getRandomValues: config?.getRandomValues || await this.getDefaultRandomValues(),
        };

        // Initialize module
        this.module = await moduleFactory(moduleConfig);
        this.initialized = true;
    }

    /**
     * Get default random values implementation
     */
    private async getDefaultRandomValues(): Promise<(arr: Uint8Array) => Uint8Array> {
        // Check for browser crypto API
        if (typeof globalThis !== 'undefined' && typeof (globalThis as any).crypto !== 'undefined' &&
            typeof (globalThis as any).crypto.getRandomValues === 'function') {
            return (arr: Uint8Array) => (globalThis as any).crypto.getRandomValues(arr);
        }
        // Check for window.crypto (browser) - use globalThis to avoid TypeScript errors
        const win = (typeof globalThis !== 'undefined' && (globalThis as any).window) ? (globalThis as any).window : undefined;
        if (win && typeof win.crypto !== 'undefined' && typeof win.crypto.getRandomValues === 'function') {
            return (arr: Uint8Array) => win.crypto.getRandomValues(arr);
        }
        // Node.js fallback - use dynamic import for ES module compatibility
        try {
            const { createRequire } = await import('module');
            const require = createRequire(import.meta.url);
            const crypto = require('crypto');
            return (arr: Uint8Array) => {
                const randomBytes = crypto.randomBytes(arr.length);
                arr.set(randomBytes);
                return arr;
            };
        } catch (error) {
            throw new Error('No random number generator available');
        }
    }

    /**
     * Ensure module is initialized
     */
    private ensureInitialized(): void {
        if (!this.initialized || !this.module) {
            throw new Error('Module not initialized. Call init() first.');
        }
    }

    /**
     * Get public key size for an algorithm
     */
    publicKeySize(algorithm: Algorithm): number {
        this.ensureInitialized();
        return this.module!.ccall('bitcoin_pqc_public_key_size', 'number', ['number'], [algorithm]);
    }

    /**
     * Get secret key size for an algorithm
     */
    secretKeySize(algorithm: Algorithm): number {
        this.ensureInitialized();
        return this.module!.ccall('bitcoin_pqc_secret_key_size', 'number', ['number'], [algorithm]);
    }

    /**
     * Get signature size for an algorithm
     */
    signatureSize(algorithm: Algorithm): number {
        this.ensureInitialized();
        return this.module!.ccall('bitcoin_pqc_signature_size', 'number', ['number'], [algorithm]);
    }

    /**
     * Generate a key pair
     * @param algorithm The algorithm to use
     * @param randomData Entropy for key generation (32 bytes for SECP256K1_SCHNORR, 128 for PQC)
     */
    private allocBytes(size: number): number {
        const mod = this.module!;
        const ptr = mod._malloc(Math.max(1, size));
        if (ptr === 0) {
            throw new Error(`WASM memory allocation failed for ${size} bytes`);
        }
        return ptr;
    }

    private allocAndCopy(data: Uint8Array): number {
        const mod = this.module!;
        const ptr = this.allocBytes(data.length);
        if (data.length > 0) {
            (mod.HEAPU8 || mod.HEAP8).set(data, ptr);
        }
        return ptr;
    }

    private zeroAndFree(ptr: number, length: number): void {
        if (ptr === 0) return;
        const mod = this.module!;
        if (length > 0) {
            (mod.HEAPU8 || mod.HEAP8).fill(0, ptr, ptr + length);
        }
        mod._free(ptr);
    }

    generateKeypair(algorithm: Algorithm, randomData: Uint8Array): KeyPair {
        this.ensureInitialized();
        const mod = this.module!;

        const minEntropy = minKeygenEntropySize(algorithm);
        if (randomData.length < minEntropy) {
            throw new Error(
                `Random data must be at least ${minEntropy} bytes for ${algorithmName(algorithm)}`
            );
        }

        const randomPtr = this.allocAndCopy(randomData);
        let keypairPtr = 0;
        let keypairAllocated = false;
        try {
            keypairPtr = this.allocBytes(32);
            (mod.HEAPU8 || mod.HEAP8).fill(0, keypairPtr, keypairPtr + 32);

            const result = mod.ccall(
                'bitcoin_pqc_keygen',
                'number',
                ['number', 'number', 'number', 'number'],
                [algorithm, keypairPtr, randomPtr, randomData.length]
            );

            if (result !== 0) {
                throw new Error(`Key generation failed with error code: ${result}`);
            }
            keypairAllocated = true;

            // Read keypair structure
            const publicKeyPtr = this.readUint32(keypairPtr + 4);
            const secretKeyPtr = this.readUint32(keypairPtr + 8);
            const publicKeySize = this.readUint32(keypairPtr + 12);
            const secretKeySize = this.readUint32(keypairPtr + 16);

            // Read keys from memory (copy before freeing native allocations)
            const heap = mod.HEAPU8 || mod.HEAP8;
            const publicKey = new Uint8Array(heap.subarray(publicKeyPtr, publicKeyPtr + publicKeySize));
            const secretKey = new Uint8Array(heap.subarray(secretKeyPtr, secretKeyPtr + secretKeySize));

            return {
                publicKey,
                secretKey,
                publicKeySize,
                secretKeySize,
            };
        } finally {
            this.zeroAndFree(randomPtr, randomData.length);
            if (keypairAllocated) {
                mod.ccall('bitcoin_pqc_keypair_free', 'void', ['number'], [keypairPtr]);
            }
            if (keypairPtr !== 0) {
                mod._free(keypairPtr);
            }
        }
    }

    /**
     * Sign a message
     * @param secretKey The secret key
     * @param message The message to sign
     * @param algorithm The algorithm to use
     */
    sign(secretKey: Uint8Array, message: Uint8Array, algorithm: Algorithm): Signature {
        this.ensureInitialized();
        const mod = this.module!;

        if (algorithm === Algorithm.SECP256K1_SCHNORR && message.length < MIN_SECP_MESSAGE_LENGTH) {
            throw new Error(
                'Message must be at least 32 bytes for SECP256K1_SCHNORR (BIP-340 message hash)'
            );
        }

        const secretKeyPtr = this.allocAndCopy(secretKey);
        let messagePtr = 0;
        let signaturePtr = 0;
        let signatureAllocated = false;
        try {
            messagePtr = this.allocAndCopy(message);
            signaturePtr = this.allocBytes(16);
            (mod.HEAPU8 || mod.HEAP8).fill(0, signaturePtr, signaturePtr + 16);

            // Set algorithm field
            if (mod.HEAP32) {
                mod.HEAP32[signaturePtr >> 2] = algorithm;
            } else {
                mod.HEAP8[signaturePtr] = algorithm & 0xFF;
                mod.HEAP8[signaturePtr + 1] = (algorithm >> 8) & 0xFF;
                mod.HEAP8[signaturePtr + 2] = (algorithm >> 16) & 0xFF;
                mod.HEAP8[signaturePtr + 3] = (algorithm >> 24) & 0xFF;
            }

            const result = mod.ccall(
                'bitcoin_pqc_sign',
                'number',
                ['number', 'number', 'number', 'number', 'number', 'number'],
                [algorithm, secretKeyPtr, secretKey.length, messagePtr, message.length, signaturePtr]
            );

            if (result !== 0) {
                throw new Error(`Signing failed with error code: ${result}`);
            }
            signatureAllocated = true;

            // Read signature structure
            const signatureDataPtr = this.readUint32(signaturePtr + 4);
            const signatureSize = this.readUint32(signaturePtr + 8);

            const heap = mod.HEAPU8 || mod.HEAP8;
            const signature = new Uint8Array(heap.subarray(signatureDataPtr, signatureDataPtr + signatureSize));

            return {
                bytes: signature,
                size: signatureSize,
            };
        } finally {
            this.zeroAndFree(secretKeyPtr, secretKey.length);
            if (messagePtr !== 0) {
                mod._free(messagePtr);
            }
            if (signatureAllocated) {
                mod.ccall('bitcoin_pqc_signature_free', 'void', ['number'], [signaturePtr]);
            }
            if (signaturePtr !== 0) {
                mod._free(signaturePtr);
            }
        }
    }

    /**
     * Verify a signature
     * @param publicKey The public key
     * @param message The original message
     * @param signature The signature to verify
     * @param algorithm The algorithm to use
     */
    verify(publicKey: Uint8Array, message: Uint8Array, signature: Signature, algorithm: Algorithm): boolean {
        this.ensureInitialized();
        const mod = this.module!;

        if (algorithm === Algorithm.SECP256K1_SCHNORR && message.length < MIN_SECP_MESSAGE_LENGTH) {
            throw new Error(
                'Message must be at least 32 bytes for SECP256K1_SCHNORR (BIP-340 message hash)'
            );
        }

        const publicKeyPtr = this.allocAndCopy(publicKey);
        let messagePtr = 0;
        let signaturePtr = 0;
        try {
            messagePtr = this.allocAndCopy(message);
            signaturePtr = this.allocAndCopy(signature.bytes);

            const result = mod.ccall(
                'bitcoin_pqc_verify',
                'number',
                ['number', 'number', 'number', 'number', 'number', 'number', 'number'],
                [algorithm, publicKeyPtr, publicKey.length, messagePtr, message.length, signaturePtr, signature.bytes.length]
            );

            return result === 0; // BITCOIN_PQC_OK = 0
        } finally {
            mod._free(publicKeyPtr);
            if (messagePtr !== 0) {
                mod._free(messagePtr);
            }
            if (signaturePtr !== 0) {
                mod._free(signaturePtr);
            }
        }
    }

    /**
     * Read a 32-bit unsigned integer from WASM memory
     */
    private readUint32(ptr: number): number {
        const mod = this.module!;
        if (mod.HEAP32) {
            return (mod.HEAP32[ptr >> 2] >>> 0);
        }
        const heap = mod.HEAP8;
        return (heap[ptr] | (heap[ptr + 1] << 8) | (heap[ptr + 2] << 16) | (heap[ptr + 3] << 24)) >>> 0;
    }

    /**
     * Get the underlying WASM module (for advanced usage)
     */
    getModule(): BitcoinPQCModule {
        this.ensureInitialized();
        return this.module!;
    }
}

// Export a singleton instance
export const bitcoinpqc = new BitcoinPQC();

// Export default
export default bitcoinpqc;

