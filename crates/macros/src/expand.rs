//! The code that the derive adds to a model.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Error, Field, Ident};

use crate::index::{Cost, Hash, Index, Step};
use crate::parse::{Column, Model};

/// The errors alone. Without hooks the compiler would also complain about `#[model(hooks)]`, several times.
pub(crate) fn mistake(model: &Ident, error: &Error) -> TokenStream {
    let error = error.to_compile_error();

    quote! {
        #error

        #[automatically_derived]
        impl ::laravel::model::Hooks for #model {}
    }
}

pub(crate) fn model(model: &Model<'_>) -> TokenStream {
    let ident = model.ident;
    let columns = model.columns.iter().map(|column| self::column(model, column));
    let fields = model.columns.iter().map(|column| column.ident);
    let indexes = model
        .columns
        .iter()
        .flat_map(|column| column.indexes.iter().map(|index| self::index(model, column, index)));
    let checks = model.others.iter().map(|field| not_encrypted(field));
    let text_checks = model.columns.iter().flat_map(on_text);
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

            const INDEXES: &'static [::laravel_waxjack::__private::Index<Self>] = &[#(#indexes),*];

            fn __seal_again(draft: &mut ::laravel::model::Draft<Self>) -> ::laravel::Result<()> {
                #(::laravel_waxjack::__private::seal_again(draft, Self::#fields)?;)*
                ::std::result::Result::Ok(())
            }
        }

        #[automatically_derived]
        #[allow(clippy::unused_async_trait_impl)]
        impl ::laravel::model::Hooks for #ident {
            async fn creating(draft: &mut ::laravel::model::Draft<Self>) -> ::laravel::Result<()> {
                ::laravel_waxjack::__private::before_create(draft)
            }

            async fn updating(&mut self, changes: &::laravel::model::Changes<Self>) -> ::laravel::Result<()> {
                ::laravel_waxjack::__private::before_update(self, changes)
            }
        }

        ::laravel_waxjack::__private::inventory::submit! {
            ::laravel_waxjack::__private::Registration::new::<#ident>()
        }

        #(#checks)*
        #(#text_checks)*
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

/// The description of a blind index over one column.
fn index(model: &Model<'_>, column: &Column<'_>, index: &Index) -> TokenStream {
    let ident = model.ident;
    let Column {
        ident: field, marker, ..
    } = column;
    let name = index.stored_name();
    let bits = index.bits.as_ref().map_or_else(|| quote!(256), |bits| quote!(#bits));
    let hash = match &index.hash {
        Some(Hash::Fast) => quote!(::laravel_waxjack::engine::IndexHash::Fast),
        Some(Hash::Slow(cost)) => slow_hash(cost),
        None => slow_hash(&Cost::default()),
    };
    let steps = index.steps.iter().map(|step| match step {
        Step::Text(variant) => quote!(::laravel_waxjack::engine::Transform::#variant),
        Step::With(function) => quote!(::laravel_waxjack::engine::Transform::Custom(#function)),
    });
    let functions = index.functions();
    let place = quote!(<#marker as ::laravel_waxjack::ColumnSpec>::FIELD.place);

    quote! {
        ::laravel_waxjack::__private::Index {
            place: #place,
            spec: ::laravel_waxjack::engine::IndexSpec {
                name: #name,
                bits: #bits,
                hash: #hash,
            },
            columns: &[::laravel_waxjack::__private::IndexColumn {
                column: #ident::#field.name(),
                name: #place.column,
                value: |model| &model.#field,
                steps: &[#(#steps),*],
            }],
            functions: &[#(#functions),*],
        }
    }
}

fn slow_hash(cost: &Cost) -> TokenStream {
    let options = [
        ("opslimit", &cost.opslimit),
        ("memlimit", &cost.memlimit),
        ("iterations", &cost.iterations),
    ];
    let options = options.into_iter().filter_map(|(name, number)| {
        let name = format_ident!("{name}");
        number.as_ref().map(|number| quote!(#name: #number,))
    });

    quote! {
        ::laravel_waxjack::engine::IndexHash::Slow(::laravel_waxjack::engine::SlowCost {
            #(#options)*
            ..::laravel_waxjack::engine::SlowCost::DEFAULT
        })
    }
}

/// Stops the compiler if a step that works on text is used on another type.
fn on_text(column: &Column<'_>) -> Vec<TokenStream> {
    let value = column.value;

    column
        .indexes
        .iter()
        .flat_map(|index| &index.steps)
        .filter_map(|step| match step {
            Step::Text(variant) => Some(quote_spanned! {variant.span()=>
                const _: () = ::laravel_waxjack::__private::on_text::<#value>();
            }),
            Step::With(_) => None,
        })
        .collect()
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
