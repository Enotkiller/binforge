use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, LitInt, parse_macro_input};

/// Derives `binforge::BinForgeStruct`, `From<T> for binforge::Value`,
/// and `TryFrom<binforge::Value> for T` for seamless struct storage and retrieval.
///
/// Supported container attributes:
/// - `#[binforge(field_capacity = 255)]`
///
/// Supported field attributes:
/// - `#[binforge(compress)]`
/// - `#[binforge(encrypt)]`
/// - `#[binforge(hash)]`
/// - `#[binforge(capacity = 64)]`
/// - `#[binforge(append_only)]`
#[proc_macro_derive(Struct, attributes(binforge))]
pub fn derive_binforge_struct(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let struct_ident = &input.ident;
    let struct_name_str = struct_ident.to_string();

    let mut struct_field_capacity: Option<u64> = None;
    for attr in &input.attrs {
        if attr.path().is_ident("binforge") {
            let res = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("field_capacity") {
                    let val = meta.value()?;
                    let lit: LitInt = val.parse()?;
                    struct_field_capacity = Some(lit.base10_parse()?);
                    return Ok(());
                }
                Err(meta.error(
                    "Unsupported container #[binforge(...)] option (expected field_capacity = N)",
                ))
            });
            if let Err(err) = res {
                return err.to_compile_error().into();
            }
        }
    }

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(named) => &named.named,
            _ => {
                return syn::Error::new_spanned(
                    &input,
                    "#[derive(Struct)] only supports structs with named fields",
                )
                .to_compile_error()
                .into();
            }
        },
        _ => {
            return syn::Error::new_spanned(
                &input,
                "#[derive(Struct)] can only be used on structs",
            )
            .to_compile_error()
            .into();
        }
    };

    let mut field_names = Vec::new();
    let mut field_idents = Vec::new();
    let mut field_opts_tokens = Vec::new();
    let mut to_entries_tokens = Vec::new();
    let mut from_map_tokens = Vec::new();

    for field in fields {
        let ident = field.ident.as_ref().unwrap();
        let name_str = ident.to_string();
        field_idents.push(ident);
        field_names.push(name_str.clone());

        let mut compress = false;
        let mut encrypt = false;
        let mut hash = false;
        let mut append_only = false;
        let mut capacity: Option<u64> = None;

        for attr in &field.attrs {
            if attr.path().is_ident("binforge") {
                let res = attr.parse_nested_meta(|meta| {
                    if meta.path.is_ident("compress") {
                        compress = true;
                        return Ok(());
                    }
                    if meta.path.is_ident("encrypt") {
                        encrypt = true;
                        return Ok(());
                    }
                    if meta.path.is_ident("hash") {
                        hash = true;
                        return Ok(());
                    }
                    if meta.path.is_ident("append_only") {
                        append_only = true;
                        return Ok(());
                    }
                    if meta.path.is_ident("capacity") {
                        let val = meta.value()?;
                        let lit: LitInt = val.parse()?;
                        capacity = Some(lit.base10_parse()?);
                        return Ok(());
                    }
                    Err(meta.error("Unsupported #[binforge(...)] option"))
                });
                if let Err(err) = res {
                    return err.to_compile_error().into();
                }
            }
        }

        let mut builder = quote! { ::binforge::EntryOptions::new() };
        if compress {
            builder = quote! { #builder.compress() };
        }
        if encrypt {
            builder = quote! { #builder.encrypt() };
        }
        if hash {
            builder = quote! { #builder.hash() };
        }
        if append_only {
            builder = quote! { #builder.append_only() };
        }
        if let Some(cap) = capacity {
            builder = quote! { #builder.with_capacity(#cap) };
        }

        field_opts_tokens.push(quote! {
            (#name_str.to_string(), #builder)
        });

        to_entries_tokens.push(quote! {
            (#name_str.to_string(), ::binforge::Entry::from(::binforge::Value::from(self.#ident)))
        });

        from_map_tokens.push(quote! {
            #ident: {
                let raw_val = map.remove(#name_str).ok_or_else(|| {
                    ::binforge::BinForgeError::InvalidData(
                        format!("Missing field '{}' when decoding struct '{}'", #name_str, #struct_name_str)
                    )
                })?;
                ::std::convert::TryFrom::try_from(raw_val)?
            }
        });
    }

    let field_capacity_fn = match struct_field_capacity {
        Some(cap) => quote! {
            fn field_capacity() -> Option<u64> {
                Some(#cap)
            }
        },
        None => quote! {},
    };

    let expanded = quote! {
        impl ::binforge::BinForgeStruct for #struct_ident {
            fn struct_name() -> &'static str {
                #struct_name_str
            }

            fn field_schema() -> Vec<(String, ::binforge::EntryOptions)> {
                vec![ #(#field_opts_tokens),* ]
            }

            fn into_entries(self) -> Vec<(String, ::binforge::Entry)> {
                vec![ #(#to_entries_tokens),* ]
            }

            #field_capacity_fn
        }

        impl From<#struct_ident> for ::binforge::Value {
            fn from(value: #struct_ident) -> Self {
                let mut map = ::std::collections::HashMap::new();
                for (k, entry) in ::binforge::BinForgeStruct::into_entries(value) {
                    map.insert(k, entry.value);
                }
                ::binforge::Value::Map(map)
            }
        }

        impl ::std::convert::TryFrom<::binforge::Value> for #struct_ident {
            type Error = ::binforge::BinForgeError;

            fn try_from(val: ::binforge::Value) -> ::binforge::BFResult<Self> {
                match val {
                    ::binforge::Value::Map(mut map) => Ok(Self {
                        #(#from_map_tokens),*
                    }),
                    other => Err(::binforge::BinForgeError::TypeMismatch {
                        expected: #struct_name_str.to_string(),
                        actual: other.val_type().to_string(),
                    }),
                }
            }
        }
    };

    TokenStream::from(expanded)
}
