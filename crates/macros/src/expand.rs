//! The code that the derive adds to a model.

use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::Field;
use syn::spanned::Spanned;

use crate::parse::{Column, Model};

pub(crate) fn model(model: &Model<'_>) -> TokenStream {
    let ident = model.ident;
    let columns = model.columns.iter().map(|column| self::column(model, column));
    let checks = model.others.iter().map(|field| not_encrypted(field));
    let index_table = model
        .options
        .blind_indexes
        .as_ref()
        .map_or_else(|| quote!("blind_indexes"), |name| quote!(#name));

    quote! {
        #(#columns)*

        #[automatically_derived]
        impl ::laravel_waxjack::Waxjack for #ident {
            const INDEX_TABLE: &'static str = #index_table;
        }

        ::laravel_waxjack::__private::inventory::submit! {
            ::laravel_waxjack::__private::Registration::new::<#ident>()
        }

        #(#checks)*
    }
}

/// The type that names an encrypted column.
fn column(model: &Model<'_>, column: &Column<'_>) -> TokenStream {
    let Model {
        ident, vis, options, ..
    } = model;
    let Column {
        ident: field,
        value,
        marker,
        ..
    } = column;
    let meta = quote!(<#ident as ::laravel::model::Model>::META);
    let key_table = options
        .table
        .as_ref()
        .map_or_else(|| quote!(#meta.table), |name| quote!(#name));
    let key_column = column
        .options
        .column
        .as_ref()
        .map_or_else(|| quote!(#ident::#field.name()), |name| quote!(#name));
    let doc = format!("The encrypted column `{ident}::{field}`.");

    quote! {
        #[doc = #doc]
        #[derive(::std::fmt::Debug, ::std::clone::Clone, ::std::marker::Copy)]
        #vis struct #marker;

        #[automatically_derived]
        impl ::laravel_waxjack::ColumnSpec for #marker {
            type Value = #value;

            const FIELD: ::laravel_waxjack::__private::Field = ::laravel_waxjack::__private::Field {
                model: #meta.name,
                table: #meta.table,
                column: #ident::#field.name(),
                place: ::laravel_waxjack::engine::Place {
                    table: #key_table,
                    column: #key_column,
                },
            };
        }
    }
}

/// Stops the compiler if a field is an encrypted column after all, under another name.
fn not_encrypted(field: &Field) -> TokenStream {
    let ty = &field.ty;
    let message = format!(
        "`{}` is an encrypted column, but its type has another name here: write `Ciphered<..>` or `Sealed<..>` in the \
         model",
        field.ident.as_ref().expect("the fields have names")
    );

    quote_spanned! {ty.span()=>
        const _: () = {
            #[allow(unused_imports)]
            use ::laravel_waxjack::__private::NotEncrypted as _;

            ::std::assert!(!<::laravel_waxjack::__private::Probe<#ty>>::IS_ENCRYPTED, #message);
        };
    }
}
