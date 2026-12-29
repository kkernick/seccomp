//! Wrapper for `scmp_arg_cmp`, the argument comparisons that
//! `Filter::add_rule_rich` chains together for a rule.

use super::raw;
use std::fmt;

/// Every comparison operator, as an enumeration for iteration.
pub static COMPARES: [Compare; 7] = [
    Compare::NotEqual,
    Compare::Equal,
    Compare::MaskedEqual,
    Compare::LessThanOrEqual,
    Compare::GreaterThanOrEqual,
    Compare::LessThan,
    Compare::GreaterThan,
];

/// A comparison operator for a syscall argument, wrapping `scmp_compare`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    /// Not equal.
    NotEqual,

    /// Equal.
    Equal,

    /// Masked equality `(datum_a & argument) == datum_b`.
    MaskedEqual,

    /// Less than.
    LessThan,

    /// Less than or equal.
    LessThanOrEqual,
    /// Greater than or equal.
    GreaterThanOrEqual,

    /// Greater than.
    GreaterThan,
}
impl Compare {
    /// Get the raw value of the comparison operator.
    #[must_use]
    pub const fn raw(self) -> raw::scmp_compare {
        match self {
            Self::NotEqual => raw::scmp_compare::SCMP_CMP_NE,
            Self::Equal => raw::scmp_compare::SCMP_CMP_EQ,
            Self::MaskedEqual => raw::scmp_compare::SCMP_CMP_MASKED_EQ,
            Self::LessThan => raw::scmp_compare::SCMP_CMP_LT,
            Self::LessThanOrEqual => raw::scmp_compare::SCMP_CMP_LE,
            Self::GreaterThanOrEqual => raw::scmp_compare::SCMP_CMP_GE,
            Self::GreaterThan => raw::scmp_compare::SCMP_CMP_GT,
        }
    }
}
impl fmt::Display for Compare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEqual => write!(f, "!="),
            Self::Equal => write!(f, "=="),
            Self::MaskedEqual => write!(f, "~="),
            Self::LessThan => write!(f, "<"),
            Self::LessThanOrEqual => write!(f, "<="),
            Self::GreaterThanOrEqual => write!(f, ">="),
            Self::GreaterThan => write!(f, ">"),
        }
    }
}

/// A single argument comparison, wrapping `scmp_arg_cmp`
#[derive(Clone, Copy, Debug)]
pub struct ArgCmp {
    /// The syscall argument number, starting at 0
    arg: u32,

    /// The comparison operator
    op: Compare,

    /// The left-hand side of the comparison.
    datum_a: u64,

    /// The right-hand side
    datum_b: u64,
}
impl ArgCmp {
    /// Construct a comparison for the syscall argument at index `arg`.
    #[must_use]
    pub const fn new(arg: u32, op: Compare, datum_a: u64) -> Self {
        Self {
            arg,
            op,
            datum_a,
            datum_b: 0,
        }
    }

    /// Construct a masked-equality comparison
    #[must_use]
    pub const fn masked_eq(arg: u32, mask: u64, value: u64) -> Self {
        Self {
            arg,
            op: Compare::MaskedEqual,
            datum_a: mask,
            datum_b: value,
        }
    }
}
impl From<ArgCmp> for raw::scmp_arg_cmp {
    fn from(cmp: ArgCmp) -> Self {
        Self {
            arg: cmp.arg,
            op: cmp.op.raw(),
            datum_a: cmp.datum_a,
            datum_b: cmp.datum_b,
        }
    }
}
impl fmt::Display for ArgCmp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.op {
            Compare::MaskedEqual => {
                write!(
                    f,
                    "arg {} & {:#x} == {:#x}",
                    self.arg, self.datum_a, self.datum_b
                )
            }
            op => write!(f, "arg {} {} {:#x}", self.arg, op, self.datum_a),
        }
    }
}
