/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    const orderLinesData = body.orderLinesData
    try {
      if (orderLinesData !== undefined && orderLinesData !== null && (typeof orderLinesData !== 'string' || orderLinesData.trim() !== '')) {
        const parsedOrderLines = typeof orderLinesData === 'string' ? JSON.parse(orderLinesData) : orderLinesData
        if (!isValidOrderLines(parsedOrderLines)) {
          throw new Error('Invalid order lines data')
        }
      }
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    } catch (err) {
      if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
        challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
        res.status(503)
        next(new Error('Sorry, we are temporarily not available! Please try again later.'))
      } else {
        challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
        next(err)
      }
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }

  function isValidOrderLines (orderLines: unknown): boolean {
    if (!Array.isArray(orderLines)) {
      return false
    }
    return orderLines.every((line) => {
      if (line === null || typeof line !== 'object' || Array.isArray(line)) {
        return false
      }
      const { productId, quantity, customerReference, couponCode } = line as Record<string, unknown>
      if (typeof productId !== 'number' || !Number.isInteger(productId)) {
        return false
      }
      if (typeof quantity !== 'number' || !Number.isInteger(quantity) || quantity < 1) {
        return false
      }
      if (customerReference !== undefined && typeof customerReference !== 'string' && !(Array.isArray(customerReference) && customerReference.every((ref) => typeof ref === 'string'))) {
        return false
      }
      if (couponCode !== undefined && typeof couponCode !== 'string') {
        return false
      }
      return true
    })
  }
}
