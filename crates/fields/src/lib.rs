use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, parse_macro_input};

#[proc_macro_derive(GetFields, attributes(nested, skip))]
pub fn derive_get_fields(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);

    let struct_name = &input.ident;

    let fields = match &input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(fields_named) => &fields_named.named,
            _ => panic!("GetFields funciona apenas em structs com campos nomeados"),
        },
        _ => panic!("GetFields funciona apenas em structs"),
    };

    let field_pushes: Vec<_> = fields
        .iter()
        .filter(|f| !f.attrs.iter().any(|field| field.path().is_ident("skip")))
        .map(|f| {
            let ident = f.ident.as_ref().unwrap();
            let is_nested = f.attrs.iter().any(|field| field.path().is_ident("nested"));
            if is_nested {
                quote! {
                    for subfield in self.#ident.get_fields() {
                        let renamed = format!("{}_{}", stringify!(#ident), subfield);
                        ret.push(renamed);
                    }
                }
            } else {
                quote! {
                    ret.push(stringify!(#ident).to_string());
                }
            }
        })
        .collect();

    quote! {
        impl #struct_name {
            pub fn get_fields(&self) -> impl Iterator<Item = String> {
                let mut ret: Vec<String> = Vec::new();
                #(#field_pushes)*
                ret.into_iter()
            }
        }
    }
    .into()
}
