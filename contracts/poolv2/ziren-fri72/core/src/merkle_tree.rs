pub mod merkle_tree_fp {
    pub trait MerkleTreeHash<F> {
        fn compress(&self, input: &[&F]) -> F;
    }
}
