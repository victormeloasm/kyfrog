// KyFrog-1024-1103-Paranoid (perfil recomendado, derivado do lattice-estimator)
struct KyFrogParams {
    int n;
    int k;
    int q;
    double sigma_s;
    double sigma_e;
    double classical_bits;
    double quantum_bits;
};

inline constexpr KyFrogParams KYFROG_PARANOID {
    1024,        // n
    1,        // k
    1103,        // q
    1.4,  // sigma_s
    1.4,  // sigma_e
    325.3, // classical_bits
    325.3    // quantum_bits
};

// Derivados (para referência / tamanhos)
// bits por coeficiente: 11
// poly (uint16_t) sem compressão: 2048 bytes
// poly bit-packed (~bits_per_coeff bits/coef): 1408 bytes

