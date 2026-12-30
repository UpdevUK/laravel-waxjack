//! The code that the derive adds to a model.

use proc_macro2::TokenStream;
use quote::{ToTokens, format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{DeriveInput, Error, Field, Ident};

use crate::index::{Cost, Covers, Hash, Index, Step};
use crate::parse::{Column, Model, has_own_hooks};

/// The errors alone. Without hooks the compiler would also complain about `#[model(hooks)]`, several times.
pub(crate) fn mistake(model: &DeriveInput, error: &Error) -> TokenStream {
    let error = error.to_compile_error();
    let ident = &model.ident;
    let hooks = (!has_own_hooks(&model.attrs)).then(|| {
        quote! {
            #[automatically_derived]
            impl ::laravel::model::Hooks for #ident {}
        }
    });

    quote! {
        #error
        #hooks
    }
}

pub(crate) fn model(model: &Model<'_>) -> TokenStream {
    let ident = model.ident;
    let columns = model.columns.iter().map(|column| self::column(model, column));
    let fields: Vec<_> = model.columns.iter().map(|column| column.ident).collect();
    let indexes = model
        .columns
        .iter()
        .flat_map(|column| {
            column
                .indexes
                .iter()
                .map(|index| self::index(model, Some(column), index))
        })
        .chain(
            model
                .compound_indexes
                .iter()
                .map(|index| self::index(model, None, index)),
        );
    let checks = model.others.iter().map(|field| not_encrypted(field));
    let text_checks = on_text(model);
    let searches = searches(model);
    let is_shared = model.options.shared_with_php;
    let index_table = model
        .options
        .blind_indexes
        .as_ref()
        .map_or_else(|| quote!("blind_indexes"), |name| quote!(#name));

    let hooks = (!model.options.own_hooks).then(|| {
        quote! {
            #[automatically_derived]
            #[allow(clippy::unused_async_trait_impl)]
            impl ::laravel::model::Hooks for #ident {
                async fn creating(draft: &mut ::laravel::model::Draft<Self>) -> ::laravel::Result<()> {
                    ::laravel_waxjack::before_create(draft)
                }

                async fn updating(&mut self, changes: &::laravel::model::Changes<Self>) -> ::laravel::Result<()> {
                    ::laravel_waxjack::before_update(self, changes)
                }
            }
        }
    });

    quote! {
        #(#columns)*

        #[automatically_derived]
        impl ::laravel_waxjack::Waxjack for #ident {
            const INDEX_TABLE: &'static str = #index_table;

            const INDEXES: &'static [::laravel_waxjack::__private::Index<Self>] = &[#(#indexes),*];

            const SHARED_WITH_PHP: bool = #is_shared;

            fn __seal_again(draft: &mut ::laravel::model::Draft<Self>) -> ::laravel::Result<()> {
                #(::laravel_waxjack::__private::seal_again(draft, Self::#fields)?;)*
                ::std::result::Result::Ok(())
            }

            fn __settle(&mut self, changes: &::laravel::model::Changes<Self>) -> ::laravel::Result<()> {
                #(::laravel_waxjack::__private::settle(&mut self.#fields, changes.old(Self::#fields))?;)*
                ::std::result::Result::Ok(())
            }
        }

        #searches

        #hooks

        ::laravel_waxjack::__private::inventory::submit! {
            ::laravel_waxjack::__private::Registration::new::<#ident>()
        }

        #(#checks)*
        #(#text_checks)*
    }
}

/// The type that names an encrypted column.
fn column(model: &Model<'_>, column: &Column<'_>) -> TokenStream {
    let Model { ident, vis, .. } = model;
    let Column {
        ident: field,
        value,
        marker,
        ..
    } = column;
    let meta = quote!(<#ident as ::laravel::model::Model>::META);
    let key_table = key_table(model);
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

/// The description of a blind index, over the column that has the attribute or over those that it names.
fn index(model: &Model<'_>, column: Option<&Column<'_>>, index: &Index) -> TokenStream {
    let name = index.stored_name();
    let bits = index.bits.as_ref().map_or_else(|| quote!(256), |bits| quote!(#bits));
    let hash = match &index.hash {
        Some(Hash::Fast) => quote!(::laravel_waxjack::engine::IndexHash::Fast),
        Some(Hash::Slow(cost)) => slow_hash(cost),
        None => slow_hash(&Cost::default()),
    };
    let functions = index.functions();
    let (place, columns, pack) = match (&index.covers, column) {
        (Covers::Column(steps), Some(column)) => (
            place(column),
            vec![index_column(model, column.ident, steps, &format_ident!("alone"))],
            None,
        ),
        (Covers::Column(_), None) => unreachable!("only a column has such an index"),
        (Covers::Columns(parts, pack), _) => (
            compound_place(model),
            parts
                .iter()
                .map(|part| index_column(model, &part.column, &part.steps, &format_ident!("part")))
                .collect(),
            pack.as_ref(),
        ),
    };
    let pack = pack.map_or_else(
        || quote!(::std::option::Option::None),
        |function| quote!(::std::option::Option::Some(#function)),
    );

    quote! {
        ::laravel_waxjack::__private::Index {
            place: #place,
            spec: ::laravel_waxjack::engine::IndexSpec {
                name: #name,
                bits: #bits,
                hash: #hash,
            },
            columns: &[#(#columns),*],
            pack: #pack,
            functions: &[#(#functions),*],
        }
    }
}

/// The constants to search with, such as `User::email_index`, in the order of the model's `INDEXES`.
fn searches(model: &Model<'_>) -> Option<TokenStream> {
    let Model { ident, vis, .. } = model;
    let alone = model.columns.iter().flat_map(|column| {
        let value = column.value;
        column
            .indexes
            .iter()
            .map(move |index| (index, quote!(#value), index.is_long()))
    });
    let compound = model.compound_indexes.iter().map(|index| {
        let values = index.parts().iter().map(|part| match model.column(&part.column) {
            Some(Column { value, is_nullable, .. }) if *is_nullable => quote!(::std::option::Option<#value>),
            Some(Column { value, .. }) => quote!(#value),
            None => model.type_of(&part.column).to_token_stream(),
        });
        let is_encrypted = index.parts().iter().all(|part| model.column(&part.column).is_some());

        (index, quote!((#(#values,)*)), index.is_long() && is_encrypted)
    });
    let searches: Vec<_> = alone
        .chain(compound)
        .enumerate()
        .map(|(position, (index, values, is_exact))| {
            let name = &index.name;
            let kind = if is_exact && !model.options.shared_with_php {
                quote!(Exact)
            } else {
                quote!(Checked)
            };
            let doc = format!("The blind index `{}` of `{ident}`.", index.stored_name());

            // With the place of the name, so that an error about a name that the framework uses points there.
            quote_spanned! {name.span()=>
                #[doc = #doc]
                #vis const #name: ::laravel_waxjack::BlindIndex<Self, #values, ::laravel_waxjack::#kind> =
                    ::laravel_waxjack::BlindIndex::new(#position);
            }
        })
        .collect();

    (!searches.is_empty()).then(|| {
        quote! {
            #[automatically_derived]
            #[allow(non_upper_case_globals, clippy::type_complexity)]
            impl #ident {
                #(#searches)*
            }
        }
    })
}

/// The names that the keys of an encrypted column depend on.
fn place(column: &Column<'_>) -> TokenStream {
    let marker = &column.marker;

    quote!(<#marker as ::laravel_waxjack::ColumnSpec>::FIELD.place)
}

fn compound_place(model: &Model<'_>) -> TokenStream {
    let table = key_table(model);

    quote! {
        ::laravel_waxjack::engine::Place {
            table: #table,
            column: ::laravel_waxjack::engine::COMPOUND_INDEXES,
        }
    }
}

fn key_table(model: &Model<'_>) -> TokenStream {
    let ident = model.ident;

    model.options.table.as_ref().map_or_else(
        || quote!(<#ident as ::laravel::model::Model>::META.table),
        |name| quote!(#name),
    )
}

/// A column under a blind index. `take` is the function that takes the value for the index.
fn index_column(model: &Model<'_>, field: &Ident, steps: &[Step], take: &Ident) -> TokenStream {
    let ident = model.ident;
    let ty = model.type_of(field);
    let name = model.column(field).map_or_else(
        || quote!(#ident::#field.name()),
        |column| {
            let place = place(column);
            quote!(#place.column)
        },
    );
    let is_encrypted = model.column(field).is_some();
    let steps = steps.iter().map(|step| match step {
        Step::Text(variant) => quote!(::laravel_waxjack::engine::Transform::#variant),
        Step::With(function) => quote!(::laravel_waxjack::engine::Transform::Custom(#function)),
    });
    // With the place of the name in the attribute, so that an error about the type points there.
    let of = quote_spanned!(field.span()=> |model| ::laravel_waxjack::__private::#take(&model.#field));
    let read = quote_spanned! {field.span()=>
        |row| ::laravel_waxjack::__private::#take(&row.try_get::<#ty>(#ident::#field.name())?)
    };

    quote! {
        ::laravel_waxjack::__private::IndexColumn {
            column: #ident::#field.name(),
            name: #name,
            of: #of,
            read: #read,
            is_changed: |model, changes| {
                ::laravel_waxjack::__private::is_changed::<#ty>(&model.#field, changes.old(#ident::#field))
            },
            is_encrypted: #is_encrypted,
            steps: &[#(#steps),*],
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
fn on_text(model: &Model<'_>) -> Vec<TokenStream> {
    let alone = model.columns.iter().flat_map(|column| {
        column.indexes.iter().filter_map(|index| match &index.covers {
            Covers::Column(steps) => Some((column.value, steps)),
            Covers::Columns(..) => None,
        })
    });
    let parts = model.compound_indexes.iter().flat_map(Index::parts).map(|part| {
        let column = model.column(&part.column);

        (
            column.map_or_else(|| model.type_of(&part.column), |column| column.value),
            &part.steps,
        )
    });

    alone
        .chain(parts)
        .flat_map(|(ty, steps)| steps.iter().map(move |step| (ty, step)))
        .filter_map(|(ty, step)| match step {
            Step::Text(variant) => Some(quote_spanned! {variant.span()=>
                const _: () = ::laravel_waxjack::__private::on_text::<#ty>();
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
