//! The code that the derive adds to a model.

use proc_macro2::{Group, Span, TokenStream, TokenTree};
use quote::{ToTokens, format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{DeriveInput, Error, Field, Ident};

use crate::bind::Form;
use crate::index::{Cost, Covers, Hash, Index, Step};
use crate::leaves::Keys;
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
    let types = fields.iter().map(|field| model.type_of(field));
    let (of_draft, of_model): (Vec<_>, Vec<_>) = model
        .columns
        .iter()
        .map(|column| {
            let sources: Vec<_> = sources(column).collect();
            let draft = unused_if(sources.is_empty(), quote!(draft));
            let from_draft = sources.iter().map(
                |source| quote_spanned!(source.span()=> ::laravel_waxjack::__private::source_of(draft, Self::#source)?),
            );
            let from_model = sources.iter().map(|source| self::source(&quote!(self), source));

            (
                quote!(|#draft| ::std::result::Result::Ok(::std::vec![#(#from_draft),*])),
                quote!(|| ::std::result::Result::Ok(::std::vec![#(#from_model),*])),
            )
        })
        .unzip();
    let are_touched = model.columns.iter().map(|column| {
        [column.ident]
            .into_iter()
            .chain(sources(column))
            .map(|field| {
                let ty = model.type_of(field);

                quote!(::laravel_waxjack::__private::is_changed::<#ty>(&self.#field, changes.old(Self::#field)))
            })
            .reduce(|one, other| quote!(#one || #other))
    });
    let bound = model
        .columns
        .iter()
        .filter(|column| sources(column).next().is_some())
        .map(|column| bound_column(model, column));
    let current = current(model);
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
    let json_checks = model.columns.iter().map(json_checks);
    let checks = model.others.iter().map(|field| not_encrypted(field));
    let text_checks = on_text(model);
    let searches = searches(model);
    let is_shared = model.options.shared_with_php;
    let tenant = tenant(model);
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
                    ::laravel_waxjack::before_update(self, changes).await
                }

                async fn deleting(&self) -> ::laravel::Result<()> {
                    ::laravel_waxjack::before_delete(self)
                }
            }
        }
    });

    quote! {
        #(#columns)*

        #[automatically_derived]
        impl ::laravel_waxjack::Waxjack for #ident {
            const INDEX_TABLE: &'static str = #index_table;

            const COLUMNS: &'static [::laravel_waxjack::__private::AnyColumn] =
                &[#(::laravel_waxjack::__private::AnyColumn::of::<#types>()),*];

            const INDEXES: &'static [::laravel_waxjack::__private::Index<Self>] = &[#(#indexes),*];

            const BOUND: &'static [::laravel_waxjack::__private::BoundColumn<Self>] = &[#(#bound),*];

            const SHARED_WITH_PHP: bool = #is_shared;

            const TENANT: ::std::option::Option<::laravel_waxjack::__private::TenantColumn<Self>> = #tenant;

            fn __query() -> ::laravel::db::Builder<Self> {
                Self::query()
            }

            fn __seal_again(draft: &mut ::laravel::model::Draft<Self>) -> ::laravel::Result<()> {
                #(::laravel_waxjack::__private::seal_again(draft, Self::#fields, #of_draft)?;)*
                ::std::result::Result::Ok(())
            }

            fn __settle(&mut self, changes: &::laravel::model::Changes<Self>) -> ::laravel::Result<bool> {
                let mut is_written = false;
                #(
                    let is_touched = #are_touched;
                    is_written |= ::laravel_waxjack::__private::settle(
                        &mut self.#fields,
                        changes.old(Self::#fields),
                        is_touched,
                        #of_model,
                    )?;
                )*
                ::std::result::Result::Ok(is_written)
            }

            #current
        }

        #searches

        #hooks

        ::laravel_waxjack::__private::inventory::submit! {
            ::laravel_waxjack::__private::Registration::new::<#ident>()
        }

        #(#checks)*
        #(#text_checks)*
        #(#json_checks)*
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
    let binding = binding(model, column);
    let json = column
        .options
        .keys
        .as_ref()
        .map_or_else(|| quote!(::std::option::Option::None), Keys::expand);
    let sources: Vec<_> = sources(column).collect();
    let types: Vec<_> = sources.iter().map(|source| model.type_of(source)).collect();
    let row = match types[..] {
        [] => None,
        [ty] => Some(quote!(#ty)),
        _ => Some(quote!((#(#types),*))),
    }
    .map(|row| {
        quote! {
            #[automatically_derived]
            impl ::laravel_waxjack::BoundSpec for #marker {
                type Row = #row;
            }
        }
    });
    let described = sources.iter().map(|source| described(model, source));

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
                json: #json,
                binding: #binding,
                sources: &[#(#described),*],
            };
        }

        // The compiler checks the names in this one, even if nothing uses the column.
        const _: ::laravel_waxjack::engine::Binding = #binding;

        #row
    }
}

/// Stops the compiler if a column with `leaves` isn't a JSON column, or if one that is has a blind index.
fn json_checks(column: &Column<'_>) -> TokenStream {
    let ty = column.value;
    let has_keys = column.options.keys.iter().map(|keys| {
        quote_spanned! {keys.span()=>
            const _: () = ::laravel_waxjack::__private::has_keys::<#ty>();
        }
    });
    let has_index = column.indexes.iter().map(|index| {
        quote_spanned! {index.name.span()=>
            const _: () = ::laravel_waxjack::__private::has_index::<#ty>();
        }
    });

    quote!(#(#has_keys)* #(#has_index)*)
}

/// Moves tokens to another place in the source, for the messages of the compiler.
fn at(place: Span, tokens: TokenStream) -> TokenStream {
    let move_token = |token| match token {
        TokenTree::Group(group) => TokenTree::Group(Group::new(group.delimiter(), at(place, group.stream()))),
        mut token => {
            token.set_span(token.span().located_at(place));
            token
        }
    };

    tokens.into_iter().map(move_token).collect()
}

/// The parameter of a function that may not need it.
fn unused_if(is_unused: bool, name: TokenStream) -> TokenStream {
    if is_unused { quote!(_) } else { name }
}

/// The value of a column that another one is bound to. An error about its type points to the name in the attribute.
fn source(model: &TokenStream, source: &Ident) -> TokenStream {
    quote_spanned!(source.span()=> ::laravel_waxjack::__private::source(&#model.#source)?)
}

/// The description of a plain column that an attribute names.
fn described(model: &Model<'_>, source: &Ident) -> TokenStream {
    let ident = model.ident;
    // With the place of the name in the attribute, so that an error about the type points there.
    let ty = at(source.span(), model.type_of(source).to_token_stream());

    quote_spanned! {source.span()=>
        ::laravel_waxjack::__private::Source::of::<#ty>(#ident::#source.name())
    }
}

/// The description of the column that says which tenant a row belongs to.
fn tenant(model: &Model<'_>) -> TokenStream {
    let Some(tenant) = &model.options.tenant else {
        return quote!(::std::option::Option::None);
    };
    let ident = model.ident;
    let source = described(model, tenant);

    quote_spanned! {tenant.span()=>
        ::std::option::Option::Some(::laravel_waxjack::__private::TenantColumn {
            source: #source,
            of_new: |draft| ::laravel_waxjack::__private::tenant_of_new(draft, #ident::#tenant),
            of: |model| ::laravel_waxjack::__private::source(&model.#tenant),
            of_old: |changes| ::laravel_waxjack::__private::source(changes.old(#ident::#tenant)),
        })
    }
}

/// The fields that a column is bound to.
fn sources<'a>(column: &'a Column<'_>) -> impl Iterator<Item = &'a Ident> {
    column.options.binding.columns.iter().map(|source| &source.column)
}

/// What ties the values of a column to their row.
fn binding(model: &Model<'_>, column: &Column<'_>) -> TokenStream {
    let ident = model.ident;
    let binding = &column.options.binding;
    let literal = binding.literal.iter();
    let names: Vec<_> = binding
        .columns
        .iter()
        .map(|source| {
            let field = &source.column;

            source
                .name
                .as_ref()
                .map_or_else(|| quote!(#ident::#field.name()), |name| quote!(#name))
        })
        .collect();
    let context = binding.form == Form::Context;
    // An error about the names points to the attribute.
    let span = binding
        .columns
        .first()
        .map_or_else(Span::call_site, |source| source.column.span());

    match binding.form {
        Form::None => quote!(::laravel_waxjack::engine::Binding::None),
        Form::Context | Form::Fields => quote_spanned! {span=>
            ::laravel_waxjack::__private::canonical(&[#(#names),*], &[#(#literal),*], #context)
        },
        Form::Raw => match &names[..] {
            [name] => quote!(::laravel_waxjack::engine::Binding::Column(#name)),
            _ => quote!(::laravel_waxjack::engine::Binding::Literal(#(#literal)*)),
        },
    }
}

/// The description of a column that is bound to others.
fn bound_column(model: &Model<'_>, column: &Column<'_>) -> TokenStream {
    let ident = model.ident;
    let field = column.ident;
    let sources: Vec<_> = sources(column).collect();
    let is_changed = |field: &Ident| {
        let ty = model.type_of(field);

        quote! {
            |model, changes| {
                ::laravel_waxjack::__private::is_changed::<#ty>(&model.#field, changes.old(#ident::#field))
            }
        }
    };
    let is_set = is_changed(field);
    let values = sources.iter().map(|source| self::source(&quote!(model), source));
    let are_changed = sources.iter().map(|source| is_changed(source));

    quote! {
        ::laravel_waxjack::__private::BoundColumn {
            column: #ident::#field.name(),
            is_changed: #is_set,
            is_null: |model| ::laravel_waxjack::__private::is_null(&model.#field),
            check: |model| ::laravel_waxjack::__private::check(&model.#field),
            is_tied: |model| ::laravel_waxjack::__private::is_tied(&model.#field, || {
                ::std::result::Result::Ok(::std::vec![#(#values),*])
            }),
            sources: &[#((#ident::#sources.name(), #are_changed)),*],
        }
    }
}

/// The function that reads bound columns, and those that they are bound to, for a model that is out of date.
fn current(model: &Model<'_>) -> TokenStream {
    let mut fields: Vec<&Ident> = Vec::new();
    for column in &model.columns {
        let mut sources = sources(column).peekable();
        if sources.peek().is_some() {
            fields.push(column.ident);
        }
        for source in sources {
            if !fields.contains(&source) {
                fields.push(source);
            }
        }
    }

    let row = unused_if(fields.is_empty(), quote!(row));

    quote! {
        fn __current(
            #row: &::laravel::db::Row,
        ) -> ::laravel::Result<::std::vec::Vec<::laravel_waxjack::__private::Patch<Self>>> {
            let patches: [::std::option::Option<::laravel_waxjack::__private::Patch<Self>>; _] = [
                #(::laravel_waxjack::__private::take(row, Self::#fields, |model| &mut model.#fields)?),*
            ];
            ::std::result::Result::Ok(patches.into_iter().flatten().collect())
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
    let of_value = model.column(field).map_or_else(
        || quote!(::std::option::Option::None),
        |_| {
            quote_spanned! {field.span()=>
                ::std::option::Option::Some(|value| {
                    ::laravel_waxjack::__private::#take(::laravel_waxjack::__private::typed::<#ty>(value)?)
                })
            }
        },
    );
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
            of_value: #of_value,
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
