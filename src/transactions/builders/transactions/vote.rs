use anyhow;

use crate::configuration::fees;
use crate::enums::{TypeGroup, TransactionType};
use crate::enums::assets::Asset;
use crate::transactions::transaction::Transaction;

pub fn build_vote(
    passphrase: &str,
    second_passphrase: Option<&str>,
    votes: Vec<String>,
    nonce: u64,
    version: u8,
    network: u8,
) -> Result<Transaction, anyhow::Error> {

    let mut transaction = Transaction::default();

    transaction.type_id = TransactionType::Vote;
    transaction.type_group = TypeGroup::Core as u32;

    transaction.asset = Asset::Votes(votes);

    transaction.amount = 0;
    transaction.fee = fees::get(TransactionType::Vote).unwrap();

    transaction.nonce = nonce;
    transaction.version = version;
    transaction.network = network;

    // recipient MUST be empty (important)
    transaction.recipient_id = String::new();

    transaction.hash(passphrase)?;
    transaction.id = Some(transaction.get_id()?);

    transaction = transaction.sign_schnorr(passphrase)?;

    if let Some(p) = second_passphrase {
        transaction = transaction.second_sign_schnorr(p)?;
    }

    Ok(transaction)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn vote_schnorr() {
        let votes = vec![
            "+02800fe25c005535be15f1a092aba211b69095f0a782224d71a541c14f3a186ef1".to_string()
        ];

        let tx = build_vote(
            "doll maple globe organ raccoon common only pause neglect athlete prize hurry",
            Some("youth soda robot orange vapor success quality silk rabbit fan model radar"),
            votes,
            2,
            2,
            63,
        ).expect("vote build");

        assert_eq!(tx.type_id as u8, 3);
        assert_eq!(tx.amount, 0);
        assert!(tx.signature.len() == 128);
        assert!(tx.second_signature.is_some());

        assert!(tx.verify().unwrap());
    }
}
