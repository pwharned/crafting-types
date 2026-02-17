package org.pwharned.ast

case class Identifier(name: String, quoted: Boolean = false):
  def normalized: String = if quoted then name else name.toUpperCase

sealed trait DataType
object DataType:
  case class Int() extends DataType
  case class BigInt() extends DataType
  case class SmallInt() extends DataType
  case class Decimal(precision: Option[scala.Int], scale: Option[scala.Int]) extends DataType
  case class Numeric(precision: Option[scala.Int], scale: Option[scala.Int]) extends DataType
  case class Float() extends DataType
  case class Double() extends DataType
  case class Varchar(length: Option[scala.Int]) extends DataType
  case class Char(length: Option[scala.Int]) extends DataType
  case class Text() extends DataType
  case class Bool() extends DataType
  case class Date() extends DataType
  case class Time(withTimeZone: Boolean = false) extends DataType
  case class Timestamp(withTimeZone: Boolean = false) extends DataType
  case class Blob() extends DataType
  case class Json() extends DataType
  case class Array(elementType: DataType) extends DataType
  case class Custom(name: String) extends DataType

case class SourceLocation(line: Int, column: Int, length: Int)
