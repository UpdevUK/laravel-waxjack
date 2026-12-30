use laravel_waxjack::Plaintext;

fn is_supported<T: Plaintext>() {}

fn main() {
    is_supported::<u64>();
}
