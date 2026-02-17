package org.pwharned.parser
sealed trait Result
object Result:
  case class Ok(next: Input, value: ParseValue) extends Result
  case class Fail(msg: String, pos: Int) extends Result
