use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, parse_macro_input};

#[proc_macro_derive(Encode)]
pub fn derive_encode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(fields) => &fields.named,
            _ => panic!("Encode derive supports only structs with named fields"),
        },
        _ => panic!("Encode derive supports only structs"),
    };

    let encode_fields = fields.iter().map(|f| {
        let ident = &f.ident;
        quote! {
            ::binforge::binforge_format::Encode::encode(&self.#ident, out);
        }
    });

    let expanded = quote! {
        impl ::binforge::binforge_format::Encode for #name {
            const TYPE_ID: u8 = 0xFE;

            fn encode(&self, out: &mut ::std::vec::Vec<u8>) {
                #(#encode_fields)*
            }
        }
    };

    TokenStream::from(expanded)
}

#[proc_macro_derive(Decode)]
pub fn derive_decode(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(fields) => &fields.named,
            _ => panic!("Decode derive supports only structs with named fields"),
        },
        _ => panic!("Decode derive supports only structs"),
    };

    let decode_fields = fields.iter().map(|f| {
        let ident = &f.ident;
        let ty = &f.ty;
        quote! {
            #ident: <#ty as ::binforge::binforge_format::Decode>::decode(input)?,
        }
    });

    let expanded = quote! {
        impl ::binforge::binforge_format::Decode for #name {
            fn decode(
                input: &mut &[u8],
            ) -> ::core::result::Result<Self, ::binforge::binforge_format::FormatError> {
                ::core::result::Result::Ok(Self {
                    #(#decode_fields)*
                })
            }
        }
    };

    TokenStream::from(expanded)
}
