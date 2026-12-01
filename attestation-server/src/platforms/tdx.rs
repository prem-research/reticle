use configfs_tsm::QuoteGenerationError;

pub struct TdxProvider;

impl TdxProvider {
    pub fn create_tdx_quote(&self, input: [u8; 64]) -> Result<Vec<u8>, QuoteGenerationError> {
        configfs_tsm::create_tdx_quote(input)
    }
}
